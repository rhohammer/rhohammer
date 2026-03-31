#include "Forges/FuzzyHammerer.hpp"

#include "Utilities/Helper.hpp"
#include "Fuzzer/PatternBuilder.hpp"
#include "main.hpp"

#include <thread>

void FuzzyHammerer::n_sided_frequency_based_hammering(DramAnalyzer &dramAnalyzer, Memory &memory, int acts,
                                                     unsigned long runtime_limit, const size_t probes_per_pattern,
                                                     bool sweep_best_pattern)
{
    // FIXME: If these arguments are really not needed, we should just remove them.
    (void)dramAnalyzer;
    (void)acts;
    size_t total_flips = 0;
    Logger::log_info(
        format_string("Starting frequency-based fuzzer run with time limit of %l minutes.", runtime_limit / 60));
    
    // make sure that this is empty (e.g., from previous call to this function)
    map_pattern_mappings_bitflips.clear();
    
    FuzzingParameterSet fuzzing_params;
    if (program_args.acts_per_ref)
    {
        Logger::log_info(format_string("Setting ACTs/tREFI to %d as given as command line argument.", program_args.acts_per_ref));
        fuzzing_params.set_fixed_acts_per_trefi((int)program_args.acts_per_ref);
    }
    fuzzing_params.print_static_parameters();
    
    #ifdef ENABLE_JSON
    nlohmann::json arr = nlohmann::json::array();
    #endif
    
    std::uniform_real_distribution<> dist(0.75, 1.25);
    
    // all patterns that triggered bit flips
    std::vector<HammeringPattern> effective_patterns;
    
    PatternAddressMapper best_mapping;
    
    size_t best_mapping_bitflips = 0;
    size_t best_hammering_pattern_bitflips = 0;
    
    const auto start_ts = get_timestamp_sec();
    const auto execution_time_limit = static_cast<int64_t>(start_ts + runtime_limit);
    
    // Check threads
    std::thread check_thread([&]() {
        PatternTask* task;
        while (!should_stop) {
            if (pattern_queue.pop(task)) {
                if (task->is_done) {
                    // check if any bit flips happend and store the number of bit flips in the corresponding
                    size_t flips = memory.check_memory(task->mapper, false, true);
                    task->flips = flips;
                    
                    if (flips > 0) {
                        hammering_pattern.address_mappings.push_back(task->mapper);
                        effective_patterns.push_back(task->pattern);
                    }
                    
                    delete task;
                }
            } else {
                std::this_thread::yield();
            }
        }
    });

    // main circle
    for (; get_timestamp_sec() < execution_time_limit; ++cnt_generated_patterns)
    {
        Logger::log_timestamp();
        Logger::log_highlight(format_string("Generating hammering pattern #%lu.", cnt_generated_patterns));
        
        fuzzing_params.randomize_parameters(true);
        
        // generate a hammering pattern: this is like a general access pattern template without concrete addresses
        hammering_pattern = HammeringPattern(fuzzing_params.get_base_period(), cr.gen);
        PatternBuilder pattern_builder(hammering_pattern);
        pattern_builder.generate_frequency_based_pattern(fuzzing_params);
        
        Logger::log_info("Abstract pattern based on aggressor IDs:");
        Logger::log_data(hammering_pattern.get_pattern_text_repr());
        Logger::log_info("Aggressor pairs, given as \"(id ...) : freq, amp, start_offset\":");
        Logger::log_data(hammering_pattern.get_agg_access_pairs_text_repr());
        
        // randomize the order of AggressorAccessPatterns to avoid biasing the PatternAddressMapper as it always assigns
        // rows in order of the AggressorAccessPatterns map (e.g., first element is assigned to the lowest DRAM row).]
        std::shuffle(hammering_pattern.agg_access_patterns.begin(), hammering_pattern.agg_access_patterns.end(), cr.gen);
        
        // then test this pattern with N different mappings (i.e., address sets)
        size_t sum_flips_one_pattern_all_mappings = 0;
        for (cnt_pattern_probes = 0; cnt_pattern_probes < probes_per_pattern; ++cnt_pattern_probes)
        {
            auto* task = new PatternTask{
                .pattern = hammering_pattern,
                .mapper = PatternAddressMapper(),
                .is_done = false,
                .flips = 0
            };

            // run attack
            probe_mapping_and_scan(task->mapper, memory, fuzzing_params, 
                                 program_args.num_dram_locations_per_mapping,
                                 dramAnalyzer.get_ref_threshold());
            
            task->is_done = true;
            
            // task in line
            while (!pattern_queue.push(task)) {
                std::this_thread::yield();
            }
            
            sum_flips_one_pattern_all_mappings += task->flips;
        }
        
        total_flips += sum_flips_one_pattern_all_mappings;
        if (sum_flips_one_pattern_all_mappings > 0)
        {
            effective_patterns.push_back(hammering_pattern);
            #ifdef ENABLE_JSON
            arr.push_back(hammering_pattern);
            #endif
        }
        
        // TODO additionally consider the number of locations where this pattern triggers bit flips besides the total
        //  number of bit flips only because we want to find a pattern that generalizes well
        // if this pattern is better than every other pattern tried out before, mark this as 'new best pattern'
        if (sum_flips_one_pattern_all_mappings > best_hammering_pattern_bitflips)
        {
            best_hammering_pattern_bitflips = sum_flips_one_pattern_all_mappings;
            
            // find the best mapping of this pattern (generally it doesn't matter as we're sweeping anyway over a chunk of
            // memory but the mapper also contains a reference to the CodeJitter, which in turn uses some parameters that we
            // want to reuse during sweeping; other mappings could differ in these parameters)
            for (const auto &m : hammering_pattern.address_mappings)
            {
                size_t num_bitflips = m.count_bitflips();
                if (num_bitflips > best_mapping_bitflips)
                {
                    best_mapping = m;
                    best_mapping_bitflips = num_bitflips;
                }
            }
        }
        
        // this is just to make sure we do not miss any bit flip..
        if ((cnt_generated_patterns % 50) == 0)
        {
            memory.check_memory_full();
        }
        
        // due to buffering it might take a while to see anything in stdout.log, so manually flush after each round to get
        // some feedback
        std::flush(std::cout);
    } // end of fuzzing
    
    // clean up
    should_stop = true;
    check_thread.join();
    
    log_overall_statistics(
        cnt_generated_patterns,
        best_mapping.get_instance_id(),
        best_mapping_bitflips,
        effective_patterns.size(),
        total_flips);
    
    // start the post-analysis stage ============================
    
    #ifdef ENABLE_JSON
    // export everything to JSON, this includes the HammeringPattern, AggressorAccessPattern, and BitFlips
    std::ofstream json_export("fuzz-summary.json");
    
    nlohmann::json meta;
    meta["start"] = start_ts;
    meta["end"] = get_timestamp_sec();
    meta["num_patterns"] = arr.size();
    //  meta["memory_config"] = DRAMAddr::get_memcfg_json();
    meta["dimm_id"] = program_args.dimm_id;
    
    nlohmann::json root;
    root["metadata"] = meta;
    root["hammering_patterns"] = arr;
    
    json_export << root << "\n";
    json_export.close();
    #endif
    
    if (
    #ifdef ENABLE_JSON
        arr.empty()
    #else
        effective_patterns.empty()
    #endif
    )
    {
        Logger::log_info("Skipping post-analysis stage as no effective patterns were found.");
    }
    else
    {
        Logger::log_info("Starting post-analysis stage.");
    }
    
    if (sweep_best_pattern)
        Logger::log_info("Skipping post-analysis stage as not implemented yet");
}

void FuzzyHammerer::probe_mapping_and_scan(PatternAddressMapper &mapper,
                                           Memory &memory,
                                           FuzzingParameterSet &fuzzing_params,
                                           size_t num_dram_locations,
                                           size_t ref_threshold)
{
    // ATTENTION: This method uses the global variable hammering_pattern to refer to the pattern that is to be hammered

    CodeJitter &code_jitter = mapper.get_code_jitter();

    // randomize the aggressor ID -> DRAM row mapping
    mapper.randomize_addresses(fuzzing_params, hammering_pattern.agg_access_patterns, true);

    // now fill the pattern with these random addresses
    std::vector<volatile char *> hammering_accesses_vec;
    mapper.export_pattern(hammering_pattern.aggressors, hammering_pattern.base_period, hammering_accesses_vec);

    // SYNC ROWS: 32 rows in the same bank of a different bank group
    // take any of the pattern's aggressors
    auto any_aggressor_row = mapper.aggressor_to_addr[hammering_pattern.aggressors[0].id];
    // find other rows that belong to the same bank but another bankgroup
    std::vector<volatile char *> sync_rows;
    auto mr = mapper.max_row;
    auto da = DRAMAddr(any_aggressor_row);
    da.add_inplace(0, 1, 0, 0, 0);
    da.set_row(mr);
    // std::cout << "sync_rows:\n";
    for (size_t i = 1; i <= 32; ++i)
    {
        da.add_inplace(0, 0, 0, i, 0);
        sync_rows.push_back((volatile char *)da.to_virt());
        // std::cout << da.to_string() << "\n";
    }
    // std::cout << std::endl;

    size_t flipped_bits = 0;
    for (size_t dram_location = 0; dram_location < num_dram_locations; ++dram_location)
    {
        mapper.bit_flips.emplace_back();
        Logger::log_info(format_string("Running pattern #%lu (%s) for address set %d (%s) at DRAM location #%ld.",
                                       cnt_generated_patterns,
                                       hammering_pattern.instance_id.c_str(),
                                       cnt_pattern_probes,
                                       mapper.get_instance_id().c_str(),
                                       dram_location));
        Logger::log_info("Aggressor ID to DRAM address mapping:");
        Logger::log_data(mapper.get_mapping_text_repr());

        // do hammering
        code_jitter.hammer_pattern_unjitted(fuzzing_params, true,
                                           fuzzing_params.flushing_strategy,
                                           fuzzing_params.fencing_strategy,
                                           fuzzing_params.get_hammering_total_num_activations(),
                                           hammering_accesses_vec,
                                           sync_rows, ref_threshold);

        // Create check task and put it into queue, instead of checking directly here
        auto* check_task = new PatternTask{
            .pattern = hammering_pattern,
            .mapper = mapper,
            .is_done = true,
            .flips = 0
        };
        
        // Put task into queue
        while (!pattern_queue.push(check_task)) {
            std::this_thread::yield();
        }
        
        // Now we don't check memory here, but in the check thread
        // But we still need to move the mapping to another location
        mapper.shift_mapping(Range<int>(1, 32).get_random_number(cr.gen), {});
    }

    // store info about this bit flip (pattern ID, mapping ID, no. of bit flips)
    map_pattern_mappings_bitflips[hammering_pattern.instance_id].emplace(mapper.get_instance_id(), flipped_bits);
}

void FuzzyHammerer::log_overall_statistics(size_t cur_round, const std::string &best_mapping_id,
                                           size_t best_mapping_num_bitflips, size_t num_effective_patterns, size_t total_flips)
{
    Logger::log_info("Fuzzing run finished successfully.");
    Logger::log_data(format_string("Number of generated patterns: %lu",
                                   cur_round));
    Logger::log_data(format_string("Number of generated mappings per pattern: %lu",
                                   program_args.num_address_mappings_per_pattern));
    Logger::log_data(format_string("Number of tested locations per pattern: %lu",
                                   program_args.num_dram_locations_per_mapping));
    Logger::log_data(format_string("Number of effective patterns: %lu",
                                   num_effective_patterns));
    Logger::log_data(format_string("Best pattern ID: %s",
                                   best_mapping_id.c_str()));
    Logger::log_data(format_string("Best pattern #bitflips: %ld",
                                   best_mapping_num_bitflips));
    Logger::log_data(format_string("Total #bitflips: %ld",
                                   total_flips));
}

FuzzyHammerer::FuzzyHammerer() : cr(CustomRandom()), should_stop(false), hammering_pattern(cr.gen)
{
    cnt_pattern_probes = 0UL;
    cnt_generated_patterns = 0UL;
    map_pattern_mappings_bitflips = std::unordered_map<std::string, std::unordered_map<std::string, int>>();
}

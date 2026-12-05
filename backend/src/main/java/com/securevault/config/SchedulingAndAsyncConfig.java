package com.securevault.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;

/**
 * Configures asynchronous background execution for post-commit breach checks
 * and scheduled nightly breach monitoring scans.
 */
@Configuration
@EnableAsync
@EnableScheduling
public class SchedulingAndAsyncConfig {

    @Bean(name = "breachMonitorExecutor")
    public Executor breachMonitorExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(4);
        executor.setQueueCapacity(100);
        executor.setThreadNamePrefix("breach-monitor-");
        executor.initialize();
        return executor;
    }
}

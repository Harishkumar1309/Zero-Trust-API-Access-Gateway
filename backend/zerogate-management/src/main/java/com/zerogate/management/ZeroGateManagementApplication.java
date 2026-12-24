package com.zerogate.management;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ZeroGateManagementApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZeroGateManagementApplication.class, args);
    }
}

package demo;

import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import java.security.MessageDigest;

// ПРИМЕР намеренно уязвимой конфигурации безопасности.
@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // SAST-002: отключён CSRF
            .csrf(csrf -> csrf.disable())
            // SAST-003: открыт доступ ко всем запросам
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }

    public byte[] hash(String password) throws Exception {
        // SAST-008: слабый алгоритм хеширования
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }

    @Deprecated
    public void legacyInit() {
        try {
            System.out.println("init legacy");
        } catch (Exception e) {
            // SAST-101: проглоченное исключение
        }
    }
}

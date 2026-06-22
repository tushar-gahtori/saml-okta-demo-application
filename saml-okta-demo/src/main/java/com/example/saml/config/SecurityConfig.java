package com.example.saml.config;

import com.example.saml.handler.SamlAuthSuccessHandler;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrations;

@Configuration
@EnableWebSecurity
// In Spring Security 5.x, method security uses @EnableGlobalMethodSecurity
// with prePostEnabled = true. In 6.x this became @EnableMethodSecurity.
@EnableGlobalMethodSecurity(prePostEnabled = true)
@RequiredArgsConstructor
public class SecurityConfig {

    private final SamlAuthSuccessHandler samlAuthSuccessHandler;
    private final GrantedAuthoritiesMapper authoritiesMapper;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
                // ── URL Authorization ────────────────────────────────────────────
                .authorizeHttpRequests(auth -> auth
                        .antMatchers("/public/**", "/login", "/error").permitAll()
                        .antMatchers("/h2-console/**").permitAll()
                        .antMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())

                // ── SAML 2.0 Login ───────────────────────────────────────────────
                // How the flow works:
                // 1. User hits /dashboard (protected)
                // 2. Saml2WebSsoAuthenticationRequestFilter intercepts,
                // builds AuthnRequest XML, signs with our private key,
                // base64 encodes it, redirects browser to Okta SSO URL
                // 3. User authenticates in Okta
                // 4. Okta POSTs SAMLResponse to /login/saml2/sso/okta
                // 5. Saml2WebSsoAuthenticationFilter receives the POST,
                // validates Okta's signature using cert from metadata XML,
                // checks NotBefore/NotOnOrAfter timestamps,
                // checks Audience matches our Entity ID,
                // extracts assertion attributes
                // 6. authoritiesMapper converts groups to ROLE_*
                // 7. samlAuthSuccessHandler fires — we persist user and redirect
                .saml2Login(saml -> saml
                        .loginPage("/login")
                        .defaultSuccessUrl("/dashboard", true)
                        .successHandler(samlAuthSuccessHandler))

                // ── SAML 2.0 Single Logout ───────────────────────────────────────
                // SP-initiated: user clicks logout → Spring builds SAML
                // LogoutRequest, signs it, sends to Okta → Okta invalidates
                // its session → Okta sends LogoutResponse back to /logout/saml2/slo
                // IdP-initiated: Okta sends LogoutRequest to /logout/saml2/slo →
                // Spring invalidates local session → sends LogoutResponse to Okta
                .saml2Logout(saml -> saml
                        .logoutUrl("/logout")
                        .logoutRequest(req -> req
                                .logoutUrl("/logout/saml2/slo"))
                        .logoutResponse(res -> res
                                .logoutUrl("/logout/saml2/slo")))
                .logout(logout -> logout
                        .logoutSuccessUrl("/login?logout"))

                // H2 console uses iframes which Spring Security blocks by default
                .headers(headers -> headers
                        .frameOptions().sameOrigin());

        return http.build();
    }

    @Bean
    public RelyingPartyRegistrationRepository relyingPartyRegistrationRepository(
            Saml2X509Credential signingCredential) {

        RelyingPartyRegistration registration = RelyingPartyRegistrations
                .fromMetadataLocation("classpath:okta-metadata.xml")
                .registrationId("okta")
                .entityId("https://localhost:8443/saml2/service-provider-metadata/okta")
                // Updated to use the modern Spring Security 5.4+ credential methods
                .signingX509Credentials(c -> c.add(signingCredential))
                .decryptionX509Credentials(c -> c.add(signingCredential))
                .build();

        return new InMemoryRelyingPartyRegistrationRepository(registration);
    }
}
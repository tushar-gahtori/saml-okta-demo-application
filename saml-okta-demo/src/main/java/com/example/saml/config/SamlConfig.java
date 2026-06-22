package com.example.saml.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.saml2.core.Saml2X509Credential;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.stream.Collectors;

@Configuration
public class SamlConfig {

    private static final String KEYSTORE_PATH = "saml-keystore.p12";
    private static final String KEYSTORE_PASSWORD = "changeit";
    private static final String KEY_ALIAS = "saml-sp";

    /**
     * Loads the SP signing credential from the PKCS12 keystore.
     *
     * KeyStore.getInstance("PKCS12") — tells Java to expect PKCS12 format.
     * keyStore.load(stream, password) — parses and decrypts the file.
     * keyStore.getKey(alias, password) — retrieves the RSA private key.
     * keyStore.getCertificate(alias) — retrieves the matching public cert.
     *
     * SIGNING type: Spring Security uses the private key to sign the
     * AuthnRequest XML sent to Okta, and embeds the cert in SP metadata
     * so Okta can verify those signatures.
     *
     * DECRYPTION type: if Okta encrypts its SAMLResponse assertion,
     * Spring Security decrypts it with this private key before reading
     * attributes.
     */
    @Bean
    public Saml2X509Credential signingCredential() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try (InputStream is = new ClassPathResource(KEYSTORE_PATH).getInputStream()) {
            keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }

        PrivateKey privateKey = (PrivateKey) keyStore.getKey(KEY_ALIAS, KEYSTORE_PASSWORD.toCharArray());

        X509Certificate certificate = (X509Certificate) keyStore.getCertificate(KEY_ALIAS);

        return new Saml2X509Credential(
                privateKey,
                certificate,
                Saml2X509Credential.Saml2X509CredentialType.SIGNING,
                Saml2X509Credential.Saml2X509CredentialType.DECRYPTION);
    }

    /**
     * Maps Okta group names from the SAML assertion to Spring Security roles.
     *
     * Spring Security calls this after validating the assertion. At that point
     * the authority values are the raw group names from the "groups" attribute.
     * We convert them to ROLE_* format so @PreAuthorize("hasRole('ADMIN')")
     * and sec:authorize="hasRole('ADMIN')" work in controllers and templates.
     */
    @Bean
    public GrantedAuthoritiesMapper authoritiesMapper() {
        return authorities -> authorities.stream()
                .map(authority -> {
                    String group = authority.getAuthority();
                    String role = switch (group) {
                        case "Admin" -> "ROLE_ADMIN";
                        case "Manager" -> "ROLE_MANAGER";
                        default -> "ROLE_USER";
                    };
                    return new SimpleGrantedAuthority(role);
                })
                .collect(Collectors.toList());
    }
}
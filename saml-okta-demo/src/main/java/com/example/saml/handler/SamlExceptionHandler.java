package com.example.saml.handler;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.saml2.core.Saml2Error;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

@ControllerAdvice
@Slf4j
public class SamlExceptionHandler {

    @ExceptionHandler(Saml2AuthenticationException.class)
    public String handleSamlAuthError(
            Saml2AuthenticationException ex, Model model) {

        Saml2Error error = ex.getSaml2Error();

        // Saml2Error.errorCode tells you exactly what failed:
        // invalid_signature — cert mismatch or tampered response
        // invalid_assertion — expired (clock skew), wrong audience
        // invalid_destination — ACS URL in Okta doesn't match Spring's
        // subject_not_found — NameID missing from assertion
        // malformed_response — XML couldn't be parsed
        log.error("SAML auth failed — code: {}, description: {}",
                error.getErrorCode(), error.getDescription(), ex);

        model.addAttribute("errorCode", error.getErrorCode());
        model.addAttribute("errorDescription", error.getDescription());
        model.addAttribute("suggestion", resolveSuggestion(error.getErrorCode()));

        return "error/saml-error";
    }

    private String resolveSuggestion(String code) {
        return switch (code) {
            case "invalid_signature" ->
                "Verify Okta's active certificate matches what's in okta-metadata.xml";
            case "invalid_assertion" ->
                "Check server clock — assertion NotOnOrAfter may have passed (>5 min skew)";
            case "invalid_destination" ->
                "ACS URL in Okta must be exactly: https://localhost:8443/login/saml2/sso/okta";
            case "subject_not_found" ->
                "Set Okta Name ID format to EmailAddress in app settings";
            default ->
                "Check DEBUG logs in VS Code terminal for the full SAML message";
        };
    }
}
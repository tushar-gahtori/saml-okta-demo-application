package com.example.saml.handler;

import com.example.saml.model.AppUser;
import com.example.saml.service.SamlUserService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;

@Component
@RequiredArgsConstructor
@Slf4j
public class SamlAuthSuccessHandler implements AuthenticationSuccessHandler {

    private final SamlUserService samlUserService;

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {

        // Safe cast — we are inside saml2Login() flow so the principal
        // is always Saml2AuthenticatedPrincipal at this point
        Saml2AuthenticatedPrincipal principal = (Saml2AuthenticatedPrincipal) authentication.getPrincipal();

        // Log everything — essential during development for verifying
        // that Okta is sending the attributes you expect
        log.info("=== SAML Authentication Success ===");
        log.info("NameID:      {}", principal.getName());
        log.info("Attributes:  {}", principal.getAttributes());
        log.info("Authorities: {}", authentication.getAuthorities());

        // Persist or update user in H2
        AppUser user = samlUserService.resolveUser(principal);

        // Store in session — controllers and templates can read
        // these without hitting the database on every request
        HttpSession session = request.getSession(true);
        session.setAttribute("currentUser", user);
        session.setAttribute("userEmail", user.getEmail());
        session.setAttribute("userRoles", user.getRoles());

        response.sendRedirect("/dashboard");
    }
}
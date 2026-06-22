package com.example.saml.controller;

import com.example.saml.model.AppUser;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import javax.servlet.http.HttpSession;

@Controller
public class HomeController {

    @GetMapping("/login")
    public String loginPage() {
        return "login";
    }

    @GetMapping("/dashboard")
    public String dashboard(
            // @AuthenticationPrincipal injects the SAML principal directly
            // from the SecurityContext — cleaner than going through
            // SecurityContextHolder.getContext().getAuthentication()
            @AuthenticationPrincipal Saml2AuthenticatedPrincipal principal,
            HttpSession session,
            Model model) {

        model.addAttribute("nameId", principal.getName());
        model.addAttribute("email", principal.getFirstAttribute("email"));
        model.addAttribute("firstName", principal.getFirstAttribute("firstName"));
        model.addAttribute("lastName", principal.getFirstAttribute("lastName"));

        AppUser user = (AppUser) session.getAttribute("currentUser");
        model.addAttribute("user", user);

        return "dashboard";
    }
}
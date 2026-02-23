package com.auth.AuthServer.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.NonNull;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.*;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.util.StringUtils;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.*;

@Configuration
@EnableWebSecurity
public class OAuth2Config {

    private final String REACT_LOGIN_URL = "/login";

    @Bean
    @Order(1)
    public SecurityFilterChain authServerChain(HttpSecurity http,RegisteredClientRepository registeredClientRepository) throws Exception {
        // 1. Instantiate the configurer
        OAuth2AuthorizationServerConfigurer authServerConfigurer = new OAuth2AuthorizationServerConfigurer();

        // 2. Map OAuth2 endpoints and apply OIDC
        http
                .securityMatcher(authServerConfigurer.getEndpointsMatcher())
                .with(authServerConfigurer, (authorizationServer) ->
                        authorizationServer
                                .clientAuthentication(authentication->{
                                    authentication.authenticationConverter(new PublicClientRefreshTokenAuthenticationConverter());
                                    authentication.authenticationProvider(new PublicClientRefreshProvider(registeredClientRepository));
                                })
                                .tokenGenerator(tokenGenerator())
                                .oidc(Customizer.withDefaults()) // Enable OpenID Connect 1.0
                )
                .authorizeHttpRequests((authorize) ->
                        authorize.anyRequest().authenticated()
                )
                // 3. Redirect to React login for OAuth2 flows
                .exceptionHandling((exceptions) -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(REACT_LOGIN_URL),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
                        )
                )
                // Accept access tokens for User Info / Client Registration
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));

        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests((authorize) -> authorize
                        .anyRequest().authenticated()
                )
//                // Redirect to React login for standard app access
//                .exceptionHandling((exceptions) -> exceptions
//                        .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint(REACT_LOGIN_URL))
//                )
                .formLogin(Customizer.withDefaults())
                .cors(Customizer.withDefaults());

        return http.build();
    }



    @Bean
    public UserDetailsService userDetailsService() {
        UserDetails user= User.withDefaultPasswordEncoder()
                .username("user")
                .password("password")
                .roles("USER")
                .build();
        return new InMemoryUserDetailsManager(user);
    }


    @Bean
    public RegisteredClientRepository registeredClientRepository() {
//        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
//                .clientId("public-client")
//                .clientSecret("secret")
//                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)  // authorization + PKCE
//                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
//                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
//                .redirectUri("http://127.0.0.1:8081/login/oauth2/code/public-client")
//                .postLogoutRedirectUri("http://127.0.0.1:8080")
//                .scope(OidcScopes.OPENID)
//                .scope(OidcScopes.PROFILE)
//                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build()).build();
//
//        return new InMemoryRegisteredClientRepository(registeredClient);

        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("public-client")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("http://127.0.0.1:8081/login/oauth2/code/public-client")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(true)
                        .requireProofKey(true)   // PKCE REQUIRED for public clients
                        .build())
                .build();
        return new InMemoryRegisteredClientRepository(registeredClient);

    }


    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        KeyPair keyPair = generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

        RSAKey build=new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();

        JWKSet jwkSet = new JWKSet(build);
        return new ImmutableJWKSet<>(jwkSet);
    }


    private static KeyPair generateKeyPair() {
        KeyPair keyPair ;
        try {
            java.security.KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            keyPair = keyPairGenerator.generateKeyPair();

        }
        catch (Exception exception){
            throw new RuntimeException("failed to generate keypair");
        }
        return keyPair;
    }


    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings(){
        return AuthorizationServerSettings.builder()
                .authorizationEndpoint("/oauth/authorize").build();
    }


    // refresh token


    OAuth2TokenCustomizer<JwtEncodingContext> customizer(){
        return context -> {
            if(context.getTokenType().getValue().equals(OidcParameterNames.ID_TOKEN)){
                Authentication principal = context.getPrincipal();
                Set<String> authorities = new HashSet<>();
                for(GrantedAuthority grantedAuthority : principal.getAuthorities()){
                    authorities.add(grantedAuthority.getAuthority());
                }
                context.getClaims().claim("authorities", authorities);
            }
        };
    }

    OAuth2TokenGenerator<?> tokenGenerator(){
        JwtGenerator jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(
                jwkSource()
        ));

        jwtGenerator.setJwtCustomizer(customizer());
        OAuth2TokenGenerator<OAuth2RefreshToken> refreshTokenOAuth2TokenGenerator= new CustomOAuth2RefreshTokenGenerator();

        return new DelegatingOAuth2TokenGenerator(jwtGenerator, refreshTokenOAuth2TokenGenerator);
    }




    public static final class CustomOAuth2RefreshTokenGenerator implements OAuth2TokenGenerator<OAuth2RefreshToken> {
        private final StringKeyGenerator refreshTokenGenerator = new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 96);
        private final Clock clock = Clock.systemUTC();

       public CustomOAuth2RefreshTokenGenerator() {}

        @Nullable
        public OAuth2RefreshToken generate(OAuth2TokenContext context) {
            if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())) {
                return null;
            }else {
                Instant issuedAt = this.clock.instant();
                Instant expiresAt = issuedAt.plus(context.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive());
                return new OAuth2RefreshToken(this.refreshTokenGenerator.generateKey(), issuedAt, expiresAt);
            }
        }
    }


    // define provider so that we can generate access token from refresh token

    private static final class PublicClientRefreshTokenAuthentication extends OAuth2ClientAuthenticationToken{

        public PublicClientRefreshTokenAuthentication(String clientId) {
            super(clientId,ClientAuthenticationMethod.NONE,null,null);
        }

        public PublicClientRefreshTokenAuthentication(RegisteredClient registeredClient) {
            super(registeredClient, ClientAuthenticationMethod.NONE, null);
        }
    }



    // create authentication converter now

    // create authentication converter now
    private static final class PublicClientRefreshTokenAuthenticationConverter implements AuthenticationConverter {
        @Override
        public @org.jspecify.annotations.Nullable Authentication convert(HttpServletRequest request) {

            // 1. FIXED: Look for GRANT_TYPE instead of ACCESS_TOKEN
            String grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE);

            // 2. FIXED: Flip the equals check to prevent NullPointerException if grantType is null
            if (!AuthorizationGrantType.REFRESH_TOKEN.getValue().equals(grantType)) {
                return null;
            }

            String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
            if (!StringUtils.hasText(clientId)) {
                return null;
            }

            return new PublicClientRefreshTokenAuthentication(clientId);
        }
    }


    // create provider

    private final class PublicClientRefreshProvider implements AuthenticationProvider {

        private final RegisteredClientRepository registeredClientRepository;

        public PublicClientRefreshProvider(RegisteredClientRepository registeredClientRepository) {
            this.registeredClientRepository = registeredClientRepository;
        }

        @Override
        public Authentication authenticate(@NonNull Authentication authentication) throws AuthenticationException {

            PublicClientRefreshTokenAuthentication auth =
                    (PublicClientRefreshTokenAuthentication) authentication;

            if (!ClientAuthenticationMethod.NONE.equals(auth.getClientAuthenticationMethod())) {
                return null;
            }

            String clientId = Objects.requireNonNull(auth.getPrincipal()).toString();

            RegisteredClient registeredClient =
                    registeredClientRepository.findByClientId(clientId);

            if (registeredClient == null) {
                throw new OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "client is not valid", null)
                );
            }

            if (!registeredClient.getClientAuthenticationMethods()
                    .contains(auth.getClientAuthenticationMethod())) {

                throw new OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT,
                                "authentication method is not registered with client",
                                null)
                );
            }

            return new PublicClientRefreshTokenAuthentication(registeredClient);
        }

        @Override
        public boolean supports(Class<?> authentication) {
            return PublicClientRefreshTokenAuthentication.class.isAssignableFrom(authentication);
        }
    }

}

package fr.dossierfacile.keycloak.executor;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class IpWhitelistExecutorFactory implements ClientPolicyExecutorProviderFactory {

    public static final String PROVIDER_ID = "df-ip-whitelist-client";
    static final String TRUSTED_PROXIES_OPTION = "trusted-proxies";

    private static final Logger logger = LoggerFactory.getLogger(IpWhitelistExecutorFactory.class);

    private List<String> trustedProxies = List.of();

    @Override
    public IpWhitelistExecutor create(KeycloakSession session) {
        return new IpWhitelistExecutor(session, trustedProxies);
    }

    @Override
    public void init(Config.Scope config) {
        String option = config.get(TRUSTED_PROXIES_OPTION, "");
        trustedProxies = Arrays.stream(option.split(",")).map(String::trim).filter(range -> !range.isEmpty()).toList();

        // Stop Keycloak at startup: with a wrong range, every client behind the proxy would be refused.
        for (String range : trustedProxies) {
            if (!IpValidationService.isValidCidrNotation(range)) {
                throw new IllegalArgumentException("Invalid CIDR range in " + TRUSTED_PROXIES_OPTION + ": " + range);
            }
        }
        logger.info("Trusted proxies: {}", trustedProxies);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "On authorization endpoint and token endpoint, this executor checks whether the client is confidential client. If not, it denies its request.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }
}
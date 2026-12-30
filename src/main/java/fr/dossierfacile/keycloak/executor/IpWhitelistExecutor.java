package fr.dossierfacile.keycloak.executor;

import jakarta.ws.rs.core.Response;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.ServiceAccountTokenRequestContext;
import org.keycloak.services.clientpolicy.context.TokenRequestContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.List;

public class IpWhitelistExecutor implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {
    private static final Logger logger = LoggerFactory.getLogger(IpWhitelistExecutor.class);
    private final KeycloakSession session;
    private final List<String> trustedProxies;

    private static final String ALLOWED_IP_RANGES_ATTR = "allowed.ip.ranges";
    private static final String X_FORWARDED_FOR = "X-Forwarded-For";

    /**
     * @param session        The Keycloak session
     * @param trustedProxies CIDR ranges of the proxies placed in front of the hosting router, may be empty
     */
    public IpWhitelistExecutor(KeycloakSession session, List<String> trustedProxies) {
        this.session = session;
        this.trustedProxies = trustedProxies;
    }

    @Override
    public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {

        logger.info("IpWhitelistExecutor called");

        boolean isTokenEndpointContext =
                context instanceof TokenRequestContext
                || context instanceof ServiceAccountTokenRequestContext;

        // Ne traiter que les jetons service account (client_credentials)
        if (! isTokenEndpointContext) {
            logger.info("Ignoring non-token endpoint context: {}", context.getClass().getSimpleName());
            return;
        }

        KeycloakContext kc = session.getContext();
        ClientModel client = kc.getClient();
        if (client == null) return;

        String remoteIp = getClientIpAddress(kc);

        if (remoteIp == null) {
            logger.error("Could not determine client IP address for client ID: {}", client.getClientId());
            throw new ClientPolicyException("Access denied from IpWhitelistExecutor: Unable to determine client IP");
        }

        String allowedIpRangesStr = client.getAttribute(ALLOWED_IP_RANGES_ATTR);
        logger.debug("Allowed IP ranges: {}", allowedIpRangesStr);

        if (allowedIpRangesStr == null || allowedIpRangesStr.isEmpty()) {
            logger.error("No allowed IP ranges configured for client ID: {}", client.getClientId());
            throw new ClientPolicyException("Access denied from IpWhitelistExecutor: No allowed IP ranges configured");
        }

        logger.debug("Client ID: {}, IP: {}", client.getClientId(), remoteIp);
        List<String> allowedIpRanges = Arrays.asList(allowedIpRangesStr.split(","));

        var isIpValid = IpValidationService.isIpInRanges(remoteIp, allowedIpRanges);

        if (isIpValid) {
            logger.info("Access granted from IpWhitelistExecutor for IP: {}", remoteIp);
        } else {
            logger.error("Access denied from IpWhitelistExecutor for IP: {}, client ID: {}", remoteIp, client.getClientId());
            throw new ClientPolicyException("Access denied from IpWhitelistExecutor", "invalid_client", Response.Status.FORBIDDEN);
        }

    }

    @Override
    public String getProviderId() {
        return IpWhitelistExecutorFactory.PROVIDER_ID;
    }

    /**
     * Read the client IP address from X-Forwarded-For.
     * <p>
     * Each proxy appends the address that contacted it, so the last address comes from the
     * hosting router. When that address is one of our trusted proxies, the caller contacted the
     * proxy, which wrote the caller's address just before. The caller can write everything else
     * in the header, as well as X-Real-IP.
     *
     * @param context The Keycloak context of the current request
     * @return The client IP address, or null if it is missing or is not an IP address
     */
    private String getClientIpAddress(KeycloakContext context) {
        List<String> headerLines = context.getHttpRequest().getHttpHeaders().getRequestHeader(X_FORWARDED_FOR);
        if (headerLines == null || headerLines.isEmpty()) {
            logger.warn("No {} header in the request", X_FORWARDED_FOR);
            return null;
        }

        // A request can carry several X-Forwarded-For lines: together they form a single list.
        // The -1 limit keeps empty entries, so that an empty last entry is refused.
        String[] addresses = String.join(",", headerLines).split(",", -1);
        int position = addresses.length - 1;
        if (isTrustedProxy(addresses[position])) {
            position--;
        }

        if (position < 0 || !IpValidationService.isValidIpAddress(addresses[position])) {
            logger.warn("No valid client IP address in {}", X_FORWARDED_FOR);
            return null;
        }
        return addresses[position].trim();
    }

    private boolean isTrustedProxy(String address) {
        return !trustedProxies.isEmpty() && IpValidationService.isIpInRanges(address, trustedProxies);
    }

}

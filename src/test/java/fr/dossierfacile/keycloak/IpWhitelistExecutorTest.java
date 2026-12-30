package fr.dossierfacile.keycloak;

import fr.dossierfacile.keycloak.executor.IpWhitelistExecutor;
import fr.dossierfacile.keycloak.executor.IpWhitelistExecutorFactory;
import jakarta.ws.rs.core.HttpHeaders;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.Config;
import org.keycloak.common.ClientConnection;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.ServiceAccountTokenRequestContext;
import org.keycloak.services.clientpolicy.context.TokenRequestContext;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("IP Whitelist Executor Tests")
class IpWhitelistExecutorTest {

    private static final String ALLOWED_IP = "203.0.113.10";
    private static final String OTHER_IP = "198.51.100.7";
    private static final String PROXY_IP = "192.0.2.241";

    private final HttpHeaders headers = mock(HttpHeaders.class);
    private final ClientModel client = mock(ClientModel.class);
    private final ClientConnection connection = mock(ClientConnection.class);
    private final KeycloakSession session = mock(KeycloakSession.class);
    private IpWhitelistExecutor executor;

    @BeforeEach
    void setUp() {
        KeycloakContext context = mock(KeycloakContext.class);
        HttpRequest request = mock(HttpRequest.class);
        when(session.getContext()).thenReturn(context);
        when(context.getClient()).thenReturn(client);
        when(context.getHttpRequest()).thenReturn(request);
        when(context.getConnection()).thenReturn(connection);
        when(request.getHttpHeaders()).thenReturn(headers);
        when(client.getClientId()).thenReturn("test-client");
        when(client.getAttribute("allowed.ip.ranges")).thenReturn("10.1.0.0/16, " + ALLOWED_IP + "/32");
        executor = new IpWhitelistExecutor(session, List.of());
    }

    @Test
    @DisplayName("Should accept a single allowed address")
    void acceptsSingleAllowedAddress() {
        forwardedFor(ALLOWED_IP);
        assertGranted();
    }

    @Test
    @DisplayName("Should refuse a single address outside the ranges")
    void refusesSingleOtherAddress() {
        forwardedFor(OTHER_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should refuse an allowed address forged by the caller")
    void refusesForgedAddress() {
        // The caller sent the first address, the router appended the second one.
        forwardedFor(ALLOWED_IP + ", " + OTHER_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should refuse an allowed address forged in a separate header")
    void refusesForgedAddressInSeparateHeader() {
        forwardedFor(ALLOWED_IP, OTHER_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should use the last address when the caller's own proxy adds others")
    void acceptsAllowedLastAddress() {
        forwardedFor("10.0.0.5, " + OTHER_IP + ", " + ALLOWED_IP);
        assertGranted();
    }

    @Test
    @DisplayName("Should use the last address of the last header")
    void acceptsAllowedLastAddressOfLastHeader() {
        forwardedFor("10.0.0.5, 10.0.0.6", OTHER_IP + ", " + ALLOWED_IP);
        assertGranted();
    }

    @Test
    @DisplayName("Should refuse a missing X-Forwarded-For without any fallback")
    void refusesMissingHeader() {
        when(headers.getHeaderString("X-Real-IP")).thenReturn(ALLOWED_IP);
        when(headers.getRequestHeader("X-Real-IP")).thenReturn(List.of(ALLOWED_IP));
        when(connection.getRemoteAddr()).thenReturn(ALLOWED_IP);

        assertDenied();
        when(headers.getRequestHeader("X-Forwarded-For")).thenReturn(null);
        assertDenied();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", " ", ",", "203.0.113.10,", "203.0.113.10, ", "203.0.113.10, unknown", "203.0.113.10, localhost",
            "203.0.113.10, 203.0.113", "203.0.113.10, 203.0.113.256", "203.0.113.10:443", "3405803786"
    })
    @DisplayName("Should refuse an invalid last address without using an earlier one")
    void refusesInvalidLastAddress(String value) {
        forwardedFor(value);
        when(connection.getRemoteAddr()).thenReturn(ALLOWED_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should refuse an empty last header without using an earlier one")
    void refusesEmptyLastHeader() {
        forwardedFor(ALLOWED_IP, "");
        assertDenied();
    }

    @ParameterizedTest
    @ValueSource(strings = {"2001:db8::1", "203.0.113.10, 2001:db8::1", "::ffff:203.0.113.10"})
    @DisplayName("Should refuse IPv6 because ranges are IPv4 only")
    void refusesIpv6(String value) {
        forwardedFor(value);
        assertDenied();
    }

    @Test
    @DisplayName("Should ignore an IPv6 address placed before the last one")
    void acceptsAllowedAddressAfterIpv6() {
        forwardedFor("2001:db8::1, " + ALLOWED_IP);
        assertGranted();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "203.0.113.10"})
    @DisplayName("Should refuse a client without a usable range")
    void refusesClientWithoutUsableRange(String ranges) {
        when(client.getAttribute("allowed.ip.ranges")).thenReturn(ranges);
        forwardedFor(ALLOWED_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should refuse a client without the ranges attribute")
    void refusesClientWithoutRanges() {
        when(client.getAttribute("allowed.ip.ranges")).thenReturn(null);
        forwardedFor(ALLOWED_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should use the address before a trusted proxy")
    void acceptsAllowedAddressBehindTrustedProxy() {
        trustProxy();
        forwardedFor(ALLOWED_IP + ", " + PROXY_IP);
        assertGranted();
        forwardedFor(ALLOWED_IP, PROXY_IP);
        assertGranted();
    }

    @Test
    @DisplayName("Should still accept a client that does not go through the trusted proxy")
    void acceptsDirectCallWhenAProxyIsTrusted() {
        trustProxy();
        forwardedFor(ALLOWED_IP);
        assertGranted();
    }

    @Test
    @DisplayName("Should refuse an address forged by a caller behind the trusted proxy")
    void refusesForgedAddressBehindTrustedProxy() {
        trustProxy();
        forwardedFor(ALLOWED_IP + ", " + OTHER_IP + ", " + PROXY_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should refuse a caller that avoids the proxy and forges its address")
    void refusesForgedProxyAddress() {
        trustProxy();
        forwardedFor(ALLOWED_IP + ", " + PROXY_IP + ", " + OTHER_IP);
        assertDenied();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            PROXY_IP, ", " + PROXY_IP, ALLOWED_IP + ", , " + PROXY_IP, ALLOWED_IP + ", unknown, " + PROXY_IP,
            ALLOWED_IP + ", " + PROXY_IP + ", " + PROXY_IP, ALLOWED_IP + ", " + PROXY_IP + ","
    })
    @DisplayName("Should refuse when the trusted proxy gives no usable address")
    void refusesTrustedProxyWithoutClientAddress(String value) {
        trustProxy();
        forwardedFor(value);
        assertDenied();
    }

    @Test
    @DisplayName("Should not skip a proxy that is not configured")
    void refusesUnknownProxy() {
        forwardedFor(ALLOWED_IP + ", " + PROXY_IP);
        assertDenied();
    }

    @Test
    @DisplayName("Should trust the proxies read by the factory")
    void usesTrustedProxiesReadByFactory() {
        Config.Scope config = mock(Config.Scope.class);
        when(config.get(eq("trusted-proxies"), any())).thenReturn("198.51.100.64/27, " + PROXY_IP + "/32");
        IpWhitelistExecutorFactory factory = new IpWhitelistExecutorFactory();
        factory.init(config);
        executor = factory.create(session);

        forwardedFor(ALLOWED_IP + ", " + PROXY_IP);
        assertGranted();
        forwardedFor(ALLOWED_IP + ", 198.51.100.90");
        assertGranted();
        forwardedFor(ALLOWED_IP + ", " + OTHER_IP);
        assertDenied();
    }

    private void trustProxy() {
        executor = new IpWhitelistExecutor(session, List.of(PROXY_IP + "/32"));
    }

    /** Each argument is one X-Forwarded-For header line, in the order received. */
    private void forwardedFor(String... lines) {
        when(headers.getRequestHeader("X-Forwarded-For")).thenReturn(List.of(lines));
        when(headers.getHeaderString("X-Forwarded-For")).thenReturn(String.join(",", lines));
    }

    private void assertGranted() {
        assertDoesNotThrow(() -> executor.executeOnEvent(mock(TokenRequestContext.class)));
        assertDoesNotThrow(() -> executor.executeOnEvent(mock(ServiceAccountTokenRequestContext.class)));
    }

    private void assertDenied() {
        assertDenied(mock(TokenRequestContext.class));
        assertDenied(mock(ServiceAccountTokenRequestContext.class));
    }

    private void assertDenied(ClientPolicyContext context) {
        assertThrows(ClientPolicyException.class, () -> executor.executeOnEvent(context));
    }
}

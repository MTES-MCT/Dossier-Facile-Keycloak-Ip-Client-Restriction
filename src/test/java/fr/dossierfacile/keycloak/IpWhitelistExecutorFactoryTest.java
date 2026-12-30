package fr.dossierfacile.keycloak;

import fr.dossierfacile.keycloak.executor.IpWhitelistExecutorFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.Config;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("IP Whitelist Executor Factory Tests")
class IpWhitelistExecutorFactoryTest {

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "192.0.2.241/32", "192.0.2.241/32, 192.0.2.242/32,"})
    @DisplayName("Should start with an empty or valid list of trusted proxies")
    void acceptsValidOption(String option) {
        assertDoesNotThrow(() -> init(option));
    }

    @ParameterizedTest
    @ValueSource(strings = {"192.0.2.241", "proxy.example.com", "192.0.2.241/32;192.0.2.242/32", "2001:db8::/32"})
    @DisplayName("Should refuse to start with an invalid trusted proxy")
    void refusesInvalidOption(String option) {
        assertThrows(IllegalArgumentException.class, () -> init(option));
    }

    private void init(String option) {
        Config.Scope config = mock(Config.Scope.class);
        when(config.get(eq("trusted-proxies"), any())).thenReturn(option);
        new IpWhitelistExecutorFactory().init(config);
    }
}

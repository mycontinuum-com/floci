package io.floci.aws.services.cognito;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.storage.InMemoryStorage;
import io.floci.aws.services.acm.AcmService;
import io.floci.aws.services.cognito.model.CognitoUser;
import io.floci.aws.services.cognito.model.UserPool;
import io.floci.aws.services.cognito.model.UserPoolClient;
import io.floci.aws.testing.MutableClock;
import io.floci.aws.testing.ParallelLocks;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

/**
 * floci.services.cognito.issuer-base-url: a pool's tokens name the configured issuer origin, with
 * the pool's Region in place of {region}, while its JWKS stays on Floci's base URL and Floci still
 * verifies its own tokens.
 */
@ResourceLock(value = ParallelLocks.PORTS, mode = ResourceAccessMode.READ)
class CognitoIssuerBaseUrlTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private CognitoService service;
    private UserPool pool;
    private UserPoolClient client;
    private CognitoUser user;

    @BeforeEach
    void setUp() {
        service = new CognitoService(new InMemoryStorage<>(), new InMemoryStorage<>(),
                new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(),
                new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(),
                "http://localhost:4566", "cloudfront.net",
                new RegionResolver("us-east-1", "000000000000"), null, mock(AcmService.class),
                null, null, null, new MutableClock());
        pool = service.createUserPool(Map.of("PoolName", "IssuerPool"), "eu-west-2");
        client = service.createUserPoolClient(pool.getId(), "c", false, false, List.of(), List.of());
        service.adminCreateUser(pool.getId(), "alice", Map.of("email", "alice@example.com"), "TempPass1!");
        service.adminSetUserPassword(pool.getId(), "alice", "Perm1234!", true);
        user = service.adminGetUser(pool.getId(), "alice");
    }

    @Test
    void unsetNamesTheBaseUrl() throws Exception {
        String token = service.generateSignedJwt(user, pool, "id", client, null);

        assertEquals("http://localhost:4566/" + pool.getId(), claims(token).path("iss").asText());
        assertEquals(Optional.of(pool.getId()), service.verifiedIssuingPoolId(token));
    }

    @Test
    void configuredOriginNamesThePoolsRegionAndStillVerifies() throws Exception {
        service.setIssuerBaseUrl("https://cognito-idp.{region}.amazonaws.com/");

        String token = service.generateSignedJwt(user, pool, "access", client, null);

        assertEquals("https://cognito-idp.eu-west-2.amazonaws.com/" + pool.getId(),
                claims(token).path("iss").asText());
        assertEquals("https://cognito-idp.eu-west-2.amazonaws.com/" + pool.getId(),
                service.getIssuer(pool.getId()));
        assertEquals("http://localhost:4566/" + pool.getId() + "/.well-known/jwks.json",
                service.getJwksUri(pool.getId()));
        assertEquals(Optional.of(pool.getId()), service.verifiedIssuingPoolId(token));
    }

    @Test
    void aTokenNamingAnotherOriginIsRefused() {
        String baseUrlToken = service.generateSignedJwt(user, pool, "id", client, null);
        service.setIssuerBaseUrl("https://cognito-idp.{region}.amazonaws.com");

        assertEquals(Optional.empty(), service.verifiedIssuingPoolId(baseUrlToken));
    }

    private static JsonNode claims(String token) throws Exception {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
    }
}

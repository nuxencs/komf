package snd.komf.mediaserver.kavita

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.defaultRequest
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.get
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.serialization.kotlinx.json.json
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class KavitaTokenProviderTest {
    private val kavita = FakeKavita()
    private val baseClient = HttpClient(MockEngine { kavita.handle(this, it) }) {
        defaultRequest { url("http://kavita/") }
        install(ContentNegotiation) { json() }
    }
    private val tokenProvider = KavitaTokenProvider(
        kavitaClient = KavitaAuthClient(baseClient),
        apiKey = "api-key",
        jwtConsumer = object : JwtConsumer {
            override fun processToExpirationDateClaim(jwt: String) = Clock.System.now().plus(7.days)
        },
        clock = Clock.System,
    )

    @Test
    fun `caches the token`() = runBlocking {
        assertEquals("token-1", tokenProvider.getToken())
        assertEquals("token-1", tokenProvider.getToken())
        assertEquals(1, kavita.authentications)
    }

    @Test
    fun `invalidate drops only the rejected token`() = runBlocking {
        val rejected = tokenProvider.getToken()
        tokenProvider.invalidate(rejected)
        assertEquals("token-2", tokenProvider.getToken())

        tokenProvider.invalidate(rejected)
        assertEquals("token-2", tokenProvider.getToken())
        assertEquals(2, kavita.authentications)
    }

    @Test
    fun `REST client authenticates again after Kavita revokes the token`() = runBlocking {
        val client = baseClient.config { kavitaBearerAuth(tokenProvider) }
        assertEquals(HttpStatusCode.OK, client.get("api/series/1").status)

        kavita.revokeAllTokens()

        assertEquals(HttpStatusCode.OK, client.get("api/series/1").status)
        assertEquals(2, kavita.authentications)
    }

    private class FakeKavita {
        var authentications = 0
            private set
        private var revokedUpTo = 0

        fun revokeAllTokens() {
            revokedUpTo = authentications
        }

        fun handle(scope: MockRequestHandleScope, request: HttpRequestData): HttpResponseData {
            if (request.url.encodedPath == "/api/plugin/authenticate") {
                authentications++
                return scope.respond(
                    """{"username":"komf","email":null,"token":"token-$authentications","apiKey":"api-key"}""",
                    headers = headersOf(HttpHeaders.ContentType, "application/json"),
                )
            }

            val tokenNumber = request.headers[HttpHeaders.Authorization]
                ?.removePrefix("Bearer token-")?.toIntOrNull()
            return if (tokenNumber != null && tokenNumber > revokedUpTo) scope.respond("{}")
            else scope.respond(
                "",
                HttpStatusCode.Unauthorized,
                headersOf(HttpHeaders.WWWAuthenticate, "Bearer"),
            )
        }
    }
}

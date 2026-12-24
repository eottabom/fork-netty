/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.resolver.dns;

import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.ReflectiveChannelFactory;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.dns.DnsResponseCode;
import io.netty.resolver.HostsFileEntriesResolver;
import io.netty.resolver.ResolvedAddressTypes;
import io.netty.util.concurrent.Future;
import io.netty.util.internal.EmptyArrays;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.Closeable;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Timeout(10)
public class DnsQueryAttemptsTest {

    private static final int DROP = -1;
    private static final int NOERROR = 0;
    private static final int SERVFAIL = 2;
    private static final int NXDOMAIN = 3;
    private static final int REFUSED = 5;

    private static EventLoopGroup group;

    @BeforeAll
    static void createGroup() {
        group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
    }

    @AfterAll
    static void destroyGroup() {
        group.shutdownGracefully();
    }

    @Test
    void timeoutFailsAfterOneQueryByDefault() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, NOERROR)) {
            Future<InetAddress> result = resolve(newBuilder(16, server).queryTimeoutMillis(200));
            assertThat(result.cause()).cause().isInstanceOf(DnsNameResolverTimeoutException.class);
            assertThat(server.queries()).isEqualTo(1);
        }
    }

    @Test
    void timeoutIsRetriedOnTheSameServer() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, NOERROR)) {
            assertThat(resolve(2, 16, server).isSuccess()).isTrue();
            assertThat(server.queries()).isEqualTo(2);
        }
    }

    @Test
    void servFailIsRetriedOnTheSameServer() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(SERVFAIL, NOERROR)) {
            assertThat(resolve(2, 16, server).isSuccess()).isTrue();
            assertThat(server.queries()).isEqualTo(2);
        }
    }

    @Test
    void nxDomainIsNotRetriedOnTheSameServer() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(NXDOMAIN, NOERROR)) {
            assertNxDomain(resolve(3, 16, server));
            assertThat(server.queries()).isEqualTo(1);
        }
    }

    @Test
    void nxDomainEndsTheRetries() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, NXDOMAIN, NOERROR)) {
            assertNxDomain(resolve(3, 16, server));
            assertThat(server.queries()).isEqualTo(2);
        }
    }

    @Test
    void allServersAreTriedBeforeTheNextAttempt() throws Exception {
        try (ScriptedDnsServer first = new ScriptedDnsServer(DROP, NOERROR);
             ScriptedDnsServer second = new ScriptedDnsServer(DROP, NOERROR)) {
            assertThat(resolve(2, 16, first, second).isSuccess()).isTrue();
            assertThat(first.queries()).isEqualTo(2);
            assertThat(second.queries()).isEqualTo(1);
        }
    }

    @Test
    void maxQueriesPerResolveStillLimitsTheAttempts() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, DROP, DROP, NOERROR)) {
            assertThat(resolve(newBuilder(3, server).queryAttempts(10)
                    .queryTimeoutMillis(200)).cause())
                    .cause().isInstanceOf(DnsNameResolverTimeoutException.class);
            assertThat(server.queries()).isEqualTo(3);
        }
    }

    @Test
    void resultIsNotDelayedByRetriesOfAnotherRecordType() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(NOERROR)) {
            assertThat(resolve(newBuilder(16, server).queryAttempts(3)
                    .resolvedAddressTypes(ResolvedAddressTypes.IPV4_PREFERRED)).isSuccess()).isTrue();
            assertThat(server.queries()).isEqualTo(1);
            assertThat(server.ipv6Queries()).isEqualTo(1);
        }
    }

    @Test
    void recordTypesShareMaxQueriesPerResolve() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, NOERROR)) {
            assertThat(resolve(newBuilder(2, server).queryAttempts(2)
                    .queryTimeoutMillis(200)
                    .resolvedAddressTypes(ResolvedAddressTypes.IPV4_PREFERRED)).cause())
                    .isInstanceOf(UnknownHostException.class);
            assertThat(server.queries()).isEqualTo(1);
            assertThat(server.ipv6Queries()).isEqualTo(1);
        }
    }

    @Test
    void lastServerDecidesIfThereIsAnotherAttempt() throws Exception {
        try (ScriptedDnsServer first = new ScriptedDnsServer(DROP, NOERROR);
             ScriptedDnsServer second = new ScriptedDnsServer(REFUSED)) {
            assertThat(resolve(2, 16, first, second).cause()).isInstanceOf(UnknownHostException.class);
            assertThat(first.queries()).isEqualTo(1);
            assertThat(second.queries()).isEqualTo(1);
        }
    }

    @Test
    void servFailIsRetriedForEachSearchDomain() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(SERVFAIL)) {
            assertThat(resolve(newBuilder(16, server).queryAttempts(2)
                    .ndots(5).searchDomains(Arrays.asList("a.test", "b.test"))).cause())
                    .isInstanceOf(UnknownHostException.class);
            // Two search domains and the name itself.
            assertThat(server.queries()).isEqualTo(6);
        }
    }

    @Test
    void eachAttemptFallsBackToTcpOnTimeout() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP);
             ServerSocket tcpServer = new ServerSocket()) {
            try {
                tcpServer.bind(server.address());
            } catch (IOException e) {
                Assumptions.abort("Unable to bind TCP and UDP to the same port: " + e.getMessage());
            }
            AtomicInteger connections = new AtomicInteger();
            Thread thread = new Thread(() -> {
                try {
                    for (;;) {
                        Socket socket = tcpServer.accept();
                        connections.incrementAndGet();
                        // Close the connection without a response, so the fallback fails as well.
                        socket.close();
                    }
                } catch (IOException ignore) {
                    // The socket was closed.
                }
            });
            thread.setDaemon(true);
            thread.start();

            assertThat(resolve(newBuilder(16, server).queryAttempts(2)
                    .socketChannelType(NioSocketChannel.class, true)).cause())
                    .cause().isInstanceOf(DnsNameResolverTimeoutException.class);
            assertThat(server.queries()).isEqualTo(2);
            assertThat(connections.get()).isEqualTo(2);
        }
    }

    @Test
    void authoritativeServerIsRetried() throws Exception {
        try (ScriptedDnsServer server = new ScriptedDnsServer(DROP, NOERROR);
             ScriptedDnsServer unused = new ScriptedDnsServer(NOERROR)) {
            DnsCache cache = new DefaultDnsCache();
            cache.cache("ns.netty.io", null, server.address().getAddress(), 60, group.next());
            // Name servers that were learned from a redirect are cached unresolved.
            AuthoritativeDnsServerCache authoritativeCache = new DefaultAuthoritativeDnsServerCache();
            authoritativeCache.cache("netty.io.", InetSocketAddress.createUnresolved("ns.netty.io", 53), 60,
                    group.next());
            DnsServerAddressStreamProvider provider = new SingletonDnsServerAddressStreamProvider(unused.address());
            try (DnsNameResolver resolver = new DnsNameResolver(
                    group.next(), new ReflectiveChannelFactory<DatagramChannel>(NioDatagramChannel.class), null, false,
                    cache, NoopDnsCnameCache.INSTANCE, authoritativeCache, null,
                    NoopDnsQueryLifecycleObserverFactory.INSTANCE, 1000, ResolvedAddressTypes.IPV4_ONLY, true,
                    16, 2, false, 4096, false, HostsFileEntriesResolver.DEFAULT, provider,
                    new ThreadLocalNameServerAddressStream(provider), EmptyArrays.EMPTY_STRINGS, 1, true, false, 0,
                    DnsNameResolverChannelStrategy.ChannelPerResolver, false, false) {
                @Override
                InetSocketAddress newRedirectServerAddress(InetAddress address) {
                    return new InetSocketAddress(address, server.address().getPort());
                }
            }) {
                assertThat(resolver.resolve("attempts.netty.io").await().isSuccess()).isTrue();
            }
            assertThat(server.queries()).isEqualTo(2);
            assertThat(unused.queries()).isEqualTo(0);
        }
    }

    @Test
    void attemptsMustBePositive() {
        assertThatThrownBy(() -> new DnsNameResolverBuilder().queryAttempts(0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static void assertNxDomain(Future<InetAddress> result) {
        assertThat(result.cause()).cause().isInstanceOfSatisfying(DnsErrorCauseException.class,
                cause -> assertThat(cause.getCode()).isEqualTo(DnsResponseCode.NXDOMAIN));
    }

    private static Future<InetAddress> resolve(int attempts, int maxQueries, ScriptedDnsServer... servers)
            throws InterruptedException {
        return resolve(newBuilder(maxQueries, servers).queryAttempts(attempts));
    }

    private static Future<InetAddress> resolve(DnsNameResolverBuilder builder) throws InterruptedException {
        try (DnsNameResolver resolver = builder.copy().build()) {
            return resolver.resolve("attempts.netty.io").await();
        }
    }

    private static DnsNameResolverBuilder newBuilder(int maxQueries, ScriptedDnsServer... servers) {
        InetSocketAddress[] addresses = Arrays.stream(servers).map(ScriptedDnsServer::address)
                .toArray(InetSocketAddress[]::new);
        return new DnsNameResolverBuilder(group.next())
                .datagramChannelType(NioDatagramChannel.class)
                .resolvedAddressTypes(ResolvedAddressTypes.IPV4_ONLY)
                .searchDomains(Collections.<String>emptyList())
                .nameServerProvider(new SequentialDnsServerAddressStreamProvider(addresses))
                .queryTimeoutMillis(1000)
                .maxQueriesPerResolve(maxQueries);
    }

    /**
     * Answers the n-th A query with the n-th response code, or not at all for {@link #DROP}. AAAA queries are never
     * answered.
     */
    private static final class ScriptedDnsServer implements Closeable {
        private final DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        private final AtomicInteger queries = new AtomicInteger();
        private final AtomicInteger ipv6Queries = new AtomicInteger();

        ScriptedDnsServer(int... script) throws IOException {
            Thread thread = new Thread(() -> serve(script));
            thread.setDaemon(true);
            thread.start();
        }

        InetSocketAddress address() {
            return (InetSocketAddress) socket.getLocalSocketAddress();
        }

        int queries() {
            return queries.get();
        }

        int ipv6Queries() {
            return ipv6Queries.get();
        }

        private void serve(int[] script) {
            byte[] buffer = new byte[512];
            try {
                for (;;) {
                    DatagramPacket query = new DatagramPacket(buffer, buffer.length);
                    socket.receive(query);
                    int end = 12;
                    while (buffer[end] != 0) {
                        end += buffer[end] + 1;
                    }
                    end += 5;
                    if (buffer[end - 3] == 28) {
                        ipv6Queries.incrementAndGet();
                        continue;
                    }
                    int code = script[Math.min(queries.getAndIncrement(), script.length - 1)];
                    if (code == DROP) {
                        continue;
                    }
                    byte[] response = Arrays.copyOf(Arrays.copyOf(buffer, end), code == NOERROR ? end + 16 : end);
                    response[2] = (byte) 0x81;
                    response[3] = (byte) (0x80 | code);
                    Arrays.fill(response, 6, 12, (byte) 0);
                    if (code == NOERROR) {
                        response[7] = 1;
                        byte[] answer = { (byte) 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3 };
                        System.arraycopy(answer, 0, response, end, answer.length);
                    }
                    socket.send(new DatagramPacket(response, response.length, query.getSocketAddress()));
                }
            } catch (IOException ignore) {
                // The socket was closed.
            }
        }

        @Override
        public void close() {
            socket.close();
        }
    }
}

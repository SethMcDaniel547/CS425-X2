#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char *host;
    char *port;
} Target;

typedef struct {
    X509 **items;
    size_t count;
} CertChain;

typedef struct {
    double *connect_ms;
    double *handshake_ms;
    size_t count;
    size_t capacity;
} Samples;

static void usage(FILE *stream)
{
    fprintf(stream, "Usage: tlscheck [-4 | -6] [-n trials] host[:port] ...\n");
}

static double elapsed_ms(const struct timespec *start,
                         const struct timespec *end)
{
    return ((double)(end->tv_sec - start->tv_sec) * 1000.0) +
           ((double)(end->tv_nsec - start->tv_nsec) / 1000000.0);
}

static int parse_target(const char *text, Target *target)
{
    const char *host_start = text;
    const char *host_end = NULL;
    const char *port_start = NULL;
    size_t host_len;

    if (text[0] == '[') {
        struct in6_addr address;
        host_start = text + 1;
        host_end = strchr(host_start, ']');
        if (host_end == NULL || host_end == host_start)
            return -1;
        if (host_end[1] != '\0' && host_end[1] != ':')
            return -1;
        if (host_end[1] == ':' && host_end[2] == '\0')
            return -1;
        {
            size_t bracketed_host_len = (size_t)(host_end - host_start);
            char *bracketed_host = malloc(bracketed_host_len + 1);
            int valid_ipv6;
            if (bracketed_host == NULL)
                return -1;
            memcpy(bracketed_host, host_start, bracketed_host_len);
            bracketed_host[bracketed_host_len] = '\0';
            valid_ipv6 = inet_pton(AF_INET6, bracketed_host, &address);
            free(bracketed_host);
            if (valid_ipv6 != 1)
                return -1;
        }
        if (host_end[1] != '\0') {
            port_start = host_end + 2;
        }
    } else {
        const char *first_colon = strchr(text, ':');
        const char *last_colon = strrchr(text, ':');
        if (strpbrk(text, "[]") != NULL)
            return -1;
        if (first_colon != NULL && first_colon == last_colon) {
            host_end = first_colon;
            port_start = first_colon + 1;
        } else if (first_colon != NULL) {
            struct in6_addr address;
            if (inet_pton(AF_INET6, text, &address) != 1)
                return -1;
        }
    }

    if (host_end == NULL)
        host_end = text + strlen(text);
    host_len = (size_t)(host_end - host_start);
    if (host_len == 0)
        return -1;

    target->host = malloc(host_len + 1);
    if (target->host == NULL)
        return -1;
    memcpy(target->host, host_start, host_len);
    target->host[host_len] = '\0';

    if (port_start == NULL) {
        target->port = strdup("443");
    } else {
        const char *digit;
        unsigned long port = 0;
        if (*port_start == '\0') {
            free(target->host);
            target->host = NULL;
            return -1;
        }
        for (digit = port_start; *digit != '\0'; digit++) {
            if (!isdigit((unsigned char)*digit)) {
                free(target->host);
                target->host = NULL;
                return -1;
            }
            port = port * 10 + (unsigned long)(*digit - '0');
            if (port > 65535) {
                free(target->host);
                target->host = NULL;
                return -1;
            }
        }
        if (port == 0) {
            free(target->host);
            target->host = NULL;
            return -1;
        }
        target->port = strdup(port_start);
    }
    if (target->port == NULL) {
        free(target->host);
        target->host = NULL;
        return -1;
    }
    return 0;
}

static void free_target(Target *target)
{
    free(target->host);
    free(target->port);
}

static int is_ip_address(const char *host)
{
    struct in_addr ipv4;
    struct in6_addr ipv6;
    return inet_pton(AF_INET, host, &ipv4) == 1 ||
           inet_pton(AF_INET6, host, &ipv6) == 1;
}

static void print_sockaddr(const struct sockaddr *address, socklen_t length,
                           char *buffer, size_t buffer_size)
{
    char host[NI_MAXHOST];
    char service[NI_MAXSERV];
    if (getnameinfo(address, length, host, sizeof(host), service,
                    sizeof(service), NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        snprintf(buffer, buffer_size, "unknown");
        return;
    }
    if (address->sa_family == AF_INET6)
        snprintf(buffer, buffer_size, "[%s]:%s", host, service);
    else
        snprintf(buffer, buffer_size, "%s:%s", host, service);
}

static void print_address(const struct sockaddr *address, socklen_t length,
                          char *buffer, size_t buffer_size)
{
    char host[NI_MAXHOST];
    if (getnameinfo(address, length, host, sizeof(host), NULL, 0,
                    NI_NUMERICHOST) != 0) {
        snprintf(buffer, buffer_size, "unknown");
        return;
    }
    snprintf(buffer, buffer_size, "%s", host);
}

static void chain_clear(CertChain *chain)
{
    size_t i;
    for (i = 0; i < chain->count; i++)
        X509_free(chain->items[i]);
    free(chain->items);
    chain->items = NULL;
    chain->count = 0;
}

static int chain_append(CertChain *chain, X509 *certificate)
{
    X509 **new_items = realloc(chain->items,
                               (chain->count + 1) * sizeof(*chain->items));
    if (new_items == NULL)
        return -1;
    chain->items = new_items;
    chain->items[chain->count] = X509_dup(certificate);
    if (chain->items[chain->count] == NULL)
        return -1;
    chain->count++;
    return 0;
}

static int copy_peer_chain(SSL *ssl, CertChain *chain)
{
    X509 *leaf = SSL_get1_peer_certificate(ssl);
    STACK_OF(X509) *peer_chain = SSL_get_peer_cert_chain(ssl);
    int i;
    int leaf_seen = 0;
    if (leaf == NULL)
        return -1;
    if (peer_chain != NULL) {
        for (i = 0; i < sk_X509_num(peer_chain); i++) {
            X509 *certificate = sk_X509_value(peer_chain, i);
            if (X509_cmp(certificate, leaf) == 0) {
                leaf_seen = 1;
                break;
            }
        }
        if (!leaf_seen && chain_append(chain, leaf) != 0) {
            X509_free(leaf);
            return -1;
        }
        for (i = 0; i < sk_X509_num(peer_chain); i++) {
            if (chain_append(chain, sk_X509_value(peer_chain, i)) != 0) {
                X509_free(leaf);
                return -1;
            }
        }
    } else if (chain_append(chain, leaf) != 0) {
        X509_free(leaf);
        return -1;
    }
    X509_free(leaf);
    return chain->count == 0 ? -1 : 0;
}

static int samples_add(Samples *samples, double connect_ms,
                       double handshake_ms)
{
    if (samples->count == samples->capacity) {
        size_t new_capacity = samples->capacity == 0 ? 8 : samples->capacity * 2;
        double *new_connect;
        double *new_handshake;
        if (new_capacity > SIZE_MAX / sizeof(double))
            return -1;
        new_connect = realloc(samples->connect_ms,
                              new_capacity * sizeof(double));
        if (new_connect == NULL)
            return -1;
        samples->connect_ms = new_connect;
        new_handshake = realloc(samples->handshake_ms,
                                new_capacity * sizeof(double));
        if (new_handshake == NULL)
            return -1;
        samples->handshake_ms = new_handshake;
        samples->capacity = new_capacity;
    }
    samples->connect_ms[samples->count] = connect_ms;
    samples->handshake_ms[samples->count] = handshake_ms;
    samples->count++;
    return 0;
}

static int compare_double(const void *left, const void *right)
{
    double a = *(const double *)left;
    double b = *(const double *)right;
    return (a > b) - (a < b);
}

static double median(double *values, size_t count)
{
    qsort(values, count, sizeof(*values), compare_double);
    if (count % 2 == 0)
        return (values[count / 2 - 1] + values[count / 2]) / 2.0;
    return values[count / 2];
}

static void print_certificate_name(X509 *certificate)
{
    char *subject = X509_NAME_oneline(X509_get_subject_name(certificate),
                                      NULL, 0);
    char *issuer = X509_NAME_oneline(X509_get_issuer_name(certificate),
                                     NULL, 0);
    printf("  s: %s\n", subject != NULL ? subject : "(unavailable)");
    printf("  i: %s\n", issuer != NULL ? issuer : "(unavailable)");
    OPENSSL_free(subject);
    OPENSSL_free(issuer);
}

static void print_san_names(X509 *leaf)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name,
                                             NULL, NULL);
    int first = 1;
    int i;
    printf("  names     ");
    if (names != NULL) {
        for (i = 0; i < sk_GENERAL_NAME_num(names); i++) {
            GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
            if (name->type == GEN_DNS) {
                const unsigned char *data =
                    ASN1_STRING_get0_data(name->d.dNSName);
                int length = ASN1_STRING_length(name->d.dNSName);
                if (length > 0 && memchr(data, '\0', (size_t)length) == NULL) {
                    printf("%s%.*s", first ? "" : ", ", length, data);
                    first = 0;
                }
            }
        }
        GENERAL_NAMES_free(names);
    }
    if (first)
        printf("(no DNS subject alternative names)");
    putchar('\n');
}

static void print_validity(X509 *certificate)
{
    int total_days = 0;
    int total_seconds = 0;
    int left_days = 0;
    int left_seconds = 0;
    time_t now = time(NULL);
    ASN1_TIME *current = ASN1_TIME_set(NULL, now);
    if (current == NULL ||
        ASN1_TIME_diff(&total_days, &total_seconds,
                       X509_get0_notBefore(certificate),
                       X509_get0_notAfter(certificate)) != 1 ||
        ASN1_TIME_diff(&left_days, &left_seconds, current,
                       X509_get0_notAfter(certificate)) != 1) {
        printf("  valid     (unable to calculate)\n");
    } else {
        printf("  valid     %d days, %d left\n", total_days, left_days);
    }
    ASN1_TIME_free(current);
}

static int certificate_dates_ok(const CertChain *chain, char *reason,
                                size_t reason_size)
{
    size_t i;
    time_t now = time(NULL);
    for (i = 0; i < chain->count; i++) {
        X509 *certificate = chain->items[i];
        int not_before = X509_cmp_time(X509_get0_notBefore(certificate), &now);
        int not_after = X509_cmp_time(X509_get0_notAfter(certificate), &now);
        if (not_before == 0) {
            snprintf(reason, reason_size,
                     "chain %zu has an invalid not-before date", i);
            return 0;
        }
        if (not_after == 0) {
            snprintf(reason, reason_size,
                     "chain %zu has an invalid not-after date", i);
            return 0;
        }
        if (not_before > 0) {
            snprintf(reason, reason_size, "chain %zu is not yet valid", i);
            return 0;
        }
        if (not_after < 0) {
            snprintf(reason, reason_size, "chain %zu has expired", i);
            return 0;
        }
    }
    snprintf(reason, reason_size, "%zu certificates are valid now",
             chain->count);
    return 1;
}

static void normalize_dns_name(char *name)
{
    size_t length = strlen(name);
    size_t i;
    if (length > 0 && name[length - 1] == '.')
        name[length - 1] = '\0';
    for (i = 0; name[i] != '\0'; i++)
        name[i] = (char)tolower((unsigned char)name[i]);
}

static int dns_name_matches(const char *host, const char *pattern)
{
    char *normalized_host = strdup(host);
    char *normalized_pattern = strdup(pattern);
    int match = 0;
    if (normalized_host == NULL || normalized_pattern == NULL)
        goto done;
    normalize_dns_name(normalized_host);
    normalize_dns_name(normalized_pattern);
    if (strncmp(normalized_pattern, "*.", 2) == 0 &&
        strchr(normalized_pattern + 2, '*') == NULL) {
        const char *suffix = normalized_pattern + 1;
        size_t host_length = strlen(normalized_host);
        size_t suffix_length = strlen(suffix);
        if (host_length > suffix_length &&
            strcmp(normalized_host + host_length - suffix_length, suffix) == 0) {
            size_t label_length = host_length - suffix_length;
            match = label_length > 0 &&
                    memchr(normalized_host, '.', label_length) == NULL;
        }
    } else if (strchr(normalized_pattern, '*') == NULL) {
        match = strcmp(normalized_host, normalized_pattern) == 0;
    }
done:
    free(normalized_host);
    free(normalized_pattern);
    return match;
}

static int certificate_name_ok(X509 *leaf, const char *host, char *reason,
                               size_t reason_size)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name,
                                             NULL, NULL);
    int i;
    int matched = 0;
    if (is_ip_address(host)) {
        snprintf(reason, reason_size,
                 "%s has no matching DNS subject alternative name", host);
        GENERAL_NAMES_free(names);
        return 0;
    }
    if (names != NULL) {
        for (i = 0; i < sk_GENERAL_NAME_num(names); i++) {
            GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
            if (name->type == GEN_DNS) {
                const unsigned char *data =
                    ASN1_STRING_get0_data(name->d.dNSName);
                int length = ASN1_STRING_length(name->d.dNSName);
                char *pattern;
                if (length <= 0 ||
                    memchr(data, '\0', (size_t)length) != NULL)
                    continue;
                pattern = malloc((size_t)length + 1);
                if (pattern == NULL)
                    continue;
                memcpy(pattern, data, (size_t)length);
                pattern[length] = '\0';
                if (dns_name_matches(host, pattern)) {
                    snprintf(reason, reason_size, "%s matches %s", host,
                             pattern);
                    matched = 1;
                    free(pattern);
                    break;
                }
                free(pattern);
            }
        }
        GENERAL_NAMES_free(names);
    }
    if (!matched)
        snprintf(reason, reason_size,
                 "%s has no matching DNS subject alternative name", host);
    return matched;
}

static int certificate_links_ok(const CertChain *chain, char *reason,
                                size_t reason_size)
{
    size_t i;
    for (i = 0; i + 1 < chain->count; i++) {
        EVP_PKEY *issuer_key;
        int signature_ok;
        if (X509_NAME_cmp(X509_get_issuer_name(chain->items[i]),
                          X509_get_subject_name(chain->items[i + 1])) != 0) {
            snprintf(reason, reason_size,
                     "chain %zu issuer does not match chain %zu subject",
                     i, i + 1);
            return 0;
        }
        issuer_key = X509_get_pubkey(chain->items[i + 1]);
        signature_ok = issuer_key != NULL &&
                       X509_verify(chain->items[i], issuer_key) == 1;
        EVP_PKEY_free(issuer_key);
        if (!signature_ok) {
            snprintf(reason, reason_size,
                     "chain %zu signature does not verify with chain %zu",
                     i, i + 1);
            return 0;
        }
    }
    snprintf(reason, reason_size, "%zu certificates, every signature checks",
             chain->count);
    return 1;
}

static int certificate_root_ok(const CertChain *chain, X509_STORE *store,
                               char *reason, size_t reason_size)
{
    size_t i;
    for (i = 0; i < chain->count; i++) {
        X509_STORE_CTX *context = X509_STORE_CTX_new();
        X509 *issuer = NULL;
        EVP_PKEY *issuer_key;
        char *issuer_name;
        int found;
        if (context == NULL)
            continue;
        if (X509_STORE_CTX_init(context, store, chain->items[i], NULL) != 1) {
            X509_STORE_CTX_free(context);
            continue;
        }
        found = X509_STORE_CTX_get1_issuer(&issuer, context,
                                           chain->items[i]);
        X509_STORE_CTX_free(context);
        if (found != 1 || issuer == NULL)
            continue;
        issuer_key = X509_get_pubkey(issuer);
        if (issuer_key != NULL &&
            X509_verify(chain->items[i], issuer_key) == 1) {
            issuer_name = X509_NAME_oneline(X509_get_subject_name(issuer),
                                            NULL, 0);
            snprintf(reason, reason_size,
                     "chain %zu is signed by %s", i,
                     issuer_name != NULL ? issuer_name : "a trusted issuer");
            OPENSSL_free(issuer_name);
            EVP_PKEY_free(issuer_key);
            X509_free(issuer);
            return 1;
        }
        EVP_PKEY_free(issuer_key);
        X509_free(issuer);
    }
    snprintf(reason, reason_size,
             "no certificate is signed by an issuer in the system trust store");
    return 0;
}

static void run_certificate_checks(const char *host, const CertChain *chain,
                                   X509_STORE *store,
                                   long openssl_result,
                                   int *all_ok)
{
    char reason[512];
    int dates_ok;
    int name_ok;
    int links_ok;
    int root_ok;
    dates_ok = certificate_dates_ok(chain, reason, sizeof(reason));
    printf("  dates     %s  %s\n", dates_ok ? "ok" : "FAIL", reason);
    name_ok = certificate_name_ok(chain->items[0], host, reason,
                                  sizeof(reason));
    printf("  name      %s  %s\n", name_ok ? "ok" : "FAIL", reason);
    links_ok = certificate_links_ok(chain, reason, sizeof(reason));
    printf("  links     %s  %s\n", links_ok ? "ok" : "FAIL", reason);
    root_ok = certificate_root_ok(chain, store, reason, sizeof(reason));
    printf("  root      %s  %s\n", root_ok ? "ok" : "FAIL", reason);
    printf("  openssl   %s  %s\n",
           openssl_result == X509_V_OK ? "ok" : "FAIL",
           X509_verify_cert_error_string(openssl_result));
    *all_ok = dates_ok && name_ok && links_ok && root_ok;
}

static void print_group(SSL *ssl)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    int group_id = SSL_get_negotiated_group(ssl);
    const char *name = group_id != 0
                           ? SSL_group_to_name(ssl, group_id)
                           : NULL;
    printf("%s", name != NULL ? name : "unknown");
#else
    (void)ssl;
    printf("unknown");
#endif
}

static int run_trial(const Target *target, int family, unsigned int trial,
                     SSL_CTX *context, CertChain *last_chain,
                     Samples *samples, int *target_reached,
                     long *last_verify_result)
{
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    struct addrinfo *address;
    struct timespec before;
    struct timespec after;
    double dns_ms;
    double connect_ms;
    double handshake_ms;
    int fd = -1;
    SSL *ssl = NULL;
    int result = -1;
    char resolved[NI_MAXHOST];
    char local[NI_MAXHOST + NI_MAXSERV + 4];
    char remote[NI_MAXHOST + NI_MAXSERV + 4];

    printf("%s  trial %u\n", target->host, trial);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    clock_gettime(CLOCK_MONOTONIC, &before);
    result = getaddrinfo(target->host, target->port, &hints, &addresses);
    clock_gettime(CLOCK_MONOTONIC, &after);
    dns_ms = elapsed_ms(&before, &after);
    if (result != 0 || addresses == NULL) {
        printf("  dns       %.1f ms  %s\n", dns_ms,
               result != 0 ? gai_strerror(result) : "no addresses returned");
        if (addresses != NULL)
            freeaddrinfo(addresses);
        return -1;
    }
    address = addresses;
    print_address(address->ai_addr, (socklen_t)address->ai_addrlen, resolved,
                  sizeof(resolved));
    printf("  dns       %.1f ms  %s -> %s:%s (%s)\n", dns_ms, target->host,
           resolved, target->port,
           address->ai_family == AF_INET6 ? "IPv6" : "IPv4");

    fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
    if (fd < 0) {
        perror("  socket");
        freeaddrinfo(addresses);
        return -1;
    }
    clock_gettime(CLOCK_MONOTONIC, &before);
    result = connect(fd, address->ai_addr, address->ai_addrlen);
    clock_gettime(CLOCK_MONOTONIC, &after);
    connect_ms = elapsed_ms(&before, &after);
    if (result != 0) {
        printf("  connect   %.1f ms  %s\n", connect_ms, strerror(errno));
        close(fd);
        freeaddrinfo(addresses);
        return -1;
    }
    *target_reached = 1;
    {
        struct sockaddr_storage local_address;
        struct sockaddr_storage remote_address;
        socklen_t local_length = sizeof(local_address);
        socklen_t remote_length = sizeof(remote_address);
        if (getsockname(fd, (struct sockaddr *)&local_address,
                        &local_length) == 0 &&
            getpeername(fd, (struct sockaddr *)&remote_address,
                        &remote_length) == 0) {
            print_sockaddr((struct sockaddr *)&local_address, local_length,
                           local, sizeof(local));
            print_sockaddr((struct sockaddr *)&remote_address, remote_length,
                           remote, sizeof(remote));
        } else {
            snprintf(local, sizeof(local), "unknown");
            snprintf(remote, sizeof(remote), "unknown");
        }
    }
    printf("  connect   %.1f ms  %s -> %s\n", connect_ms, local, remote);

    ssl = SSL_new(context);
    if (ssl == NULL || SSL_set_fd(ssl, fd) != 1) {
        fprintf(stderr, "  TLS setup failed\n");
        goto cleanup;
    }
    if (!is_ip_address(target->host)) {
        if (SSL_set_tlsext_host_name(ssl, target->host) != 1) {
            fprintf(stderr, "  SNI setup failed\n");
            goto cleanup;
        }
        if (SSL_set1_host(ssl, target->host) != 1) {
            fprintf(stderr, "  hostname setup failed\n");
            goto cleanup;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &before);
    result = SSL_connect(ssl);
    clock_gettime(CLOCK_MONOTONIC, &after);
    handshake_ms = elapsed_ms(&before, &after);
    if (result != 1) {
        int error = SSL_get_error(ssl, result);
        fprintf(stderr, "  handshake %.1f ms  failed: %s\n", handshake_ms,
                error == SSL_ERROR_SYSCALL ? strerror(errno)
                                           : "TLS handshake error");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    printf("  handshake %.1f ms  %s %s ", handshake_ms,
           SSL_get_version(ssl), SSL_get_cipher_name(ssl));
    print_group(ssl);
    putchar('\n');
    if (samples_add(samples, connect_ms, handshake_ms) != 0) {
        fprintf(stderr, "unable to store timing samples\n");
        goto cleanup;
    }
    chain_clear(last_chain);
    if (copy_peer_chain(ssl, last_chain) != 0) {
        fprintf(stderr, "unable to copy server certificate chain\n");
        goto cleanup;
    }
    *last_verify_result = SSL_get_verify_result(ssl);
    result = 0;
cleanup:
    SSL_free(ssl);
    close(fd);
    freeaddrinfo(addresses);
    return result;
}

static int process_target(const Target *target, int family,
                          unsigned int trials, SSL_CTX *context,
                          X509_STORE *store)
{
    Samples samples = {0};
    CertChain chain = {0};
    unsigned int i;
    int any_trial_failed = 0;
    int reached = 0;
    int checks_ok = 0;
    long openssl_result = X509_V_OK;
    double min_connect = 0.0;
    double min_handshake = 0.0;

    for (i = 0; i < trials; i++) {
        if (run_trial(target, family, i + 1, context, &chain, &samples,
                      &reached, &openssl_result) != 0)
            any_trial_failed = 1;
    }
    if (chain.count > 0) {
        size_t j;
        printf("%s  certificate\n", target->host);
        print_san_names(chain.items[0]);
        print_validity(chain.items[0]);
        for (j = 0; j < chain.count; j++) {
            printf("  chain %zu", j);
            print_certificate_name(chain.items[j]);
        }
        run_certificate_checks(target->host, &chain, store, openssl_result,
                               &checks_ok);
        printf("  result    %s\n", checks_ok ? "PASS" : "FAIL");
    } else {
        fprintf(stderr, "%s: no certificate chain received\n", target->host);
    }
    if (samples.count > 0) {
        size_t j;
        min_connect = samples.connect_ms[0];
        min_handshake = samples.handshake_ms[0];
        for (j = 1; j < samples.count; j++) {
            if (samples.connect_ms[j] < min_connect)
                min_connect = samples.connect_ms[j];
            if (samples.handshake_ms[j] < min_handshake)
                min_handshake = samples.handshake_ms[j];
        }
        printf("%s  connect min %.1f ms, median %.1f ms; "
               "handshake min %.1f ms, median %.1f ms\n",
               target->host, min_connect,
               median(samples.connect_ms, samples.count), min_handshake,
               median(samples.handshake_ms, samples.count));
    }
    chain_clear(&chain);
    free(samples.connect_ms);
    free(samples.handshake_ms);
    if (!reached || any_trial_failed)
        return 1;
    return checks_ok ? 0 : 2;
}

int main(int argc, char **argv)
{
    int family = AF_UNSPEC;
    unsigned int trials = 1;
    int option;
    int index;
    int exit_status = 0;
    SSL_CTX *context = NULL;
    X509_STORE *store = NULL;
    int target_count;

    while ((option = getopt(argc, argv, "46n:")) != -1) {
        switch (option) {
        case '4':
            if (family == AF_INET6) {
                usage(stderr);
                return 1;
            }
            family = AF_INET;
            break;
        case '6':
            if (family == AF_INET) {
                usage(stderr);
                return 1;
            }
            family = AF_INET6;
            break;
        case 'n': {
            char *end = NULL;
            unsigned long value;
            errno = 0;
            value = strtoul(optarg, &end, 10);
            if (errno != 0 || *optarg == '\0' || *end != '\0' ||
                value == 0 || value > UINT_MAX) {
                fprintf(stderr, "invalid trial count: %s\n", optarg);
                usage(stderr);
                return 1;
            }
            trials = (unsigned int)value;
            break;
        }
        default:
            usage(stderr);
            return 1;
        }
    }
    target_count = argc - optind;
    if (target_count < 1) {
        usage(stderr);
        return 1;
    }

    SSL_library_init();
    SSL_load_error_strings();
    context = SSL_CTX_new(TLS_client_method());
    store = X509_STORE_new();
    if (context == NULL || store == NULL) {
        fprintf(stderr, "unable to initialize OpenSSL\n");
        SSL_CTX_free(context);
        X509_STORE_free(store);
        return 1;
    }
    if (SSL_CTX_set_default_verify_paths(context) != 1)
        fprintf(stderr, "warning: could not load OpenSSL's system trust store\n");
    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
    if (X509_STORE_set_default_paths(store) != 1)
        fprintf(stderr, "warning: could not load the system trust store\n");

    for (index = optind; index < argc; index++) {
        Target target = {0};
        int status;
        if (parse_target(argv[index], &target) != 0) {
            fprintf(stderr, "malformed target: %s\n", argv[index]);
            usage(stderr);
            exit_status = 1;
            continue;
        }
        status = process_target(&target, family, trials, context, store);
        if (status == 1)
            exit_status = 1;
        else if (status == 2 && exit_status == 0)
            exit_status = 2;
        free_target(&target);
    }
    X509_STORE_free(store);
    SSL_CTX_free(context);
    return exit_status;
}

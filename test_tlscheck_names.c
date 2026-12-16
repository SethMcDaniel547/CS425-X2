#define main tlscheck_program_main
#include "tlscheck.c"
#undef main

int main(void)
{
    X509 *certificate = X509_new();
    X509 *items[1];
    CertChain chain;
    char reason[128];
    ASN1_TIME *not_before;
    ASN1_TIME *not_after;
    time_t now = time(NULL);
    int valid;

    if (certificate == NULL)
        return 1;
    items[0] = certificate;
    chain.items = items;
    chain.count = 1;
    not_before = ASN1_TIME_set(NULL, now - 60);
    not_after = ASN1_TIME_set(NULL, now + 86400);
    if (not_before == NULL || not_after == NULL ||
        X509_set1_notBefore(certificate, not_before) != 1 ||
        X509_set1_notAfter(certificate, not_after) != 1) {
        ASN1_TIME_free(not_before);
        ASN1_TIME_free(not_after);
        X509_free(certificate);
        return 1;
    }
    valid = certificate_dates_ok(&chain, reason, sizeof(reason));
    if (!valid) {
        ASN1_TIME_free(not_before);
        ASN1_TIME_free(not_after);
        X509_free(certificate);
        return 1;
    }
    ASN1_TIME_free(not_after);
    not_after = ASN1_TIME_set(NULL, now - 60);
    if (not_after == NULL || X509_set1_notAfter(certificate, not_after) != 1 ||
        certificate_dates_ok(&chain, reason, sizeof(reason))) {
        ASN1_TIME_free(not_before);
        ASN1_TIME_free(not_after);
        X509_free(certificate);
        return 1;
    }
    ASN1_TIME_free(not_before);
    ASN1_TIME_free(not_after);
    X509_free(certificate);

    if (!dns_name_matches("expired.badssl.com", "*.badssl.com"))
        return 1;
    if (dns_name_matches("badssl.com", "*.badssl.com"))
        return 1;
    if (dns_name_matches("a.b.badssl.com", "*.badssl.com"))
        return 1;
    if (!dns_name_matches("WWW.Example.COM.", "www.example.com"))
        return 1;
    if (dns_name_matches("www.example.com", "w*.example.com"))
        return 1;
    if (dns_name_matches("a.example.com", "*.*.example.com"))
        return 1;
    return 0;
}

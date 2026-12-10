import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lightweight standalone Bouncy Castle 1.86 HTTP CA + RFC 6960 OCSP + RFC 5280 CRL responder
 * used by EXP-7 (I2 adversarial verification) on localhost.
 */
public final class LabPkiHelper {

    private static final byte[] SHA256_DIGEST_INFO_PREFIX = new byte[]{
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
            0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };

    private static KeyPair caKeyPair;
    private static X509Certificate caCert;
    private static X500Name caSubject;
    private static final AtomicLong SERIAL_SEQ = new AtomicLong(1000L);
    private static final Set<BigInteger> REVOKED_SERIALS = ConcurrentHashMap.newKeySet();
    private static final Map<String, PrivateKey> ISSUED_KEYS = new ConcurrentHashMap<>();
    private static int boundPort;

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        int requestedPort = args.length > 0 ? Integer.parseInt(args[0]) : 0;
        Path outDir = Path.of(args.length > 1 ? args[1] : ".");
        Files.createDirectories(outDir);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        caKeyPair = kpg.generateKeyPair();
        caSubject = new X500Name("CN=Chasca Lab Root CA, O=Chasca Security Lab, C=PE");

        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(
                caSubject, BigInteger.ONE, new Date(now - 3_600_000L), new Date(now + 86_400_000L * 365L), caSubject, caKeyPair.getPublic()
        );
        caBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        caBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
        ContentSigner caSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKeyPair.getPrivate());
        caCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(caBuilder.build(caSigner));

        byte[] caCertDer = caCert.getEncoded();
        Files.writeString(outDir.resolve("ca.pem"), toPem(caCertDer, "CERTIFICATE"), StandardCharsets.UTF_8);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", requestedPort), 0);
        boundPort = server.getAddress().getPort();
        server.setExecutor(Executors.newFixedThreadPool(8));

        server.createContext("/ca.crt", exchange -> sendBytes(exchange, 200, "application/pkix-cert", caCertDer));
        server.createContext("/crl.crl", LabPkiHelper::handleCrlRequest);
        server.createContext("/ocsp", LabPkiHelper::handleOcspRequest);
        server.createContext("/control/issue-cert", LabPkiHelper::handleIssueCert);
        server.createContext("/control/sign-auth", LabPkiHelper::handleSignAuth);
        server.createContext("/control/sign-digest", LabPkiHelper::handleSignDigest);
        server.createContext("/control/health", exchange -> sendJson(exchange, 200, "{\"status\":\"UP\",\"port\":" + boundPort + "}"));
        server.start();

        Files.writeString(outDir.resolve("pki_port.txt"), String.valueOf(boundPort), StandardCharsets.UTF_8);
        System.out.println("LAB_PKI_READY port=" + boundPort);
        System.out.flush();

        Thread.currentThread().join();
    }

    private static void handleIssueCert(HttpExchange exchange) throws IOException {
        try {
            Map<String, String> params = parseSimpleFormOrQuery(readBodyString(exchange));
            String dni = params.getOrDefault("dni", "23837036");
            String cn = params.getOrDefault("cn", "LAB USER");
            String mode = params.getOrDefault("mode", "GOOD"); // GOOD | REVOKED | UNREACHABLE | EXPIRED | CRL_ONLY_REVOKED

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();

            BigInteger serial = BigInteger.valueOf(SERIAL_SEQ.incrementAndGet());
            if ("REVOKED".equalsIgnoreCase(mode) || "CRL_ONLY_REVOKED".equalsIgnoreCase(mode)) {
                REVOKED_SERIALS.add(serial);
            }

            long now = System.currentTimeMillis();
            Date notBefore = new Date(now - 86_400_000L * 2L);
            Date notAfter = "EXPIRED".equalsIgnoreCase(mode)
                    ? new Date(now - 3_600_000L)
                    : new Date(now + 86_400_000L * 30L);

            X500Name subject = new X500Name("CN=" + cn + ", SERIALNUMBER=DNI" + dni + ", O=RENIEC, C=PE");
            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    caSubject, serial, notBefore, notAfter, subject, kp.getPublic()
            );
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));

            String baseUrl = "UNREACHABLE".equalsIgnoreCase(mode)
                    ? "http://127.0.0.1:19999"
                    : "http://127.0.0.1:" + boundPort;

            ASN1EncodableVector aiaVec = new ASN1EncodableVector();
            if (!"CRL_ONLY_REVOKED".equalsIgnoreCase(mode)) {
                aiaVec.add(new AccessDescription(AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, baseUrl + "/ocsp")));
            }
            aiaVec.add(new AccessDescription(AccessDescription.id_ad_caIssuers, new GeneralName(GeneralName.uniformResourceIdentifier, "http://127.0.0.1:" + boundPort + "/ca.crt")));
            builder.addExtension(Extension.authorityInfoAccess, false, AuthorityInformationAccess.getInstance(new DERSequence(aiaVec)));

            String crlUrl = "CRL_ONLY_REVOKED".equalsIgnoreCase(mode)
                    ? (baseUrl + "/crl.crl?s=" + serial.toString())
                    : (baseUrl + "/crl.crl");
            DistributionPointName dpn = new DistributionPointName(
                    new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl))
            );
            DistributionPoint dp = new DistributionPoint(dpn, null, null);
            builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[]{dp}));

            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKeyPair.getPrivate());
            X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));

            String keyId = UUID.randomUUID().toString();
            ISSUED_KEYS.put(keyId, kp.getPrivate());

            String certPem = toPem(cert.getEncoded(), "CERTIFICATE");
            String hexSerial = serial.toString(16).toUpperCase(Locale.ROOT);
            String json = "{\"keyId\":\"" + keyId + "\",\"serialHex\":\"" + hexSerial + "\",\"subjectDn\":\""
                    + escapeJson(cert.getSubjectX500Principal().getName()) + "\",\"certificatePem\":\""
                    + escapeJson(certPem) + "\"}";
            sendJson(exchange, 200, json);
        } catch (Exception e) {
            sendJson(exchange, 500, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void handleSignAuth(HttpExchange exchange) throws IOException {
        try {
            Map<String, String> params = parseSimpleFormOrQuery(readBodyString(exchange));
            PrivateKey key = ISSUED_KEYS.get(params.get("keyId"));
            String nonce = params.get("nonce");
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(key);
            sig.update(nonce.getBytes(StandardCharsets.UTF_8));
            String b64 = Base64.getEncoder().encodeToString(sig.sign());
            sendJson(exchange, 200, "{\"signatureBase64\":\"" + b64 + "\"}");
        } catch (Exception e) {
            sendJson(exchange, 500, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void handleSignDigest(HttpExchange exchange) throws IOException {
        try {
            Map<String, String> params = parseSimpleFormOrQuery(readBodyString(exchange));
            PrivateKey key = ISSUED_KEYS.get(params.get("keyId"));
            String hashHex = params.get("hashHex").trim().toLowerCase(Locale.ROOT);
            byte[] rawHash = HexFormat.of().parseHex(hashHex);
            byte[] digestInfo = new byte[SHA256_DIGEST_INFO_PREFIX.length + rawHash.length];
            System.arraycopy(SHA256_DIGEST_INFO_PREFIX, 0, digestInfo, 0, SHA256_DIGEST_INFO_PREFIX.length);
            System.arraycopy(rawHash, 0, digestInfo, SHA256_DIGEST_INFO_PREFIX.length, rawHash.length);
            Signature sig = Signature.getInstance("NONEwithRSA");
            sig.initSign(key);
            sig.update(digestInfo);
            String b64 = Base64.getEncoder().encodeToString(sig.sign());
            sendJson(exchange, 200, "{\"signatureBase64\":\"" + b64 + "\"}");
        } catch (Exception e) {
            sendJson(exchange, 500, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void handleCrlRequest(HttpExchange exchange) throws IOException {
        try {
            Date now = new Date();
            Date nextUpdate = new Date(now.getTime() + 300_000L);
            X509v2CRLBuilder crlBuilder = new X509v2CRLBuilder(caSubject, now);
            crlBuilder.setNextUpdate(nextUpdate);
            for (BigInteger revSerial : REVOKED_SERIALS) {
                crlBuilder.addCRLEntry(revSerial, new Date(now.getTime() - 60_000L), CRLReason.keyCompromise);
            }
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKeyPair.getPrivate());
            X509CRLHolder holder = crlBuilder.build(signer);
            sendBytes(exchange, 200, "application/pkix-crl", holder.getEncoded());
        } catch (Exception e) {
            sendJson(exchange, 500, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static void handleOcspRequest(HttpExchange exchange) throws IOException {
        try {
            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
            OCSPReq ocspReq = new OCSPReq(reqBytes);
            DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
            BasicOCSPRespBuilder respBuilder = new BasicOCSPRespBuilder(
                    new RespID(new JcaX509CertificateHolder(caCert).getSubject())
            );
            Date now = new Date();
            Date nextUpdate = new Date(now.getTime() + 300_000L);

            for (Req r : ocspReq.getRequestList()) {
                BigInteger serial = r.getCertID().getSerialNumber();
                CertificateStatus status = REVOKED_SERIALS.contains(serial)
                        ? new RevokedStatus(new Date(now.getTime() - 60_000L), CRLReason.keyCompromise)
                        : CertificateStatus.GOOD;
                respBuilder.addResponse(r.getCertID(), status, now, nextUpdate, null);
            }

            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caKeyPair.getPrivate());
            BasicOCSPResp basicResp = respBuilder.build(signer, new X509CertificateHolder[]{new X509CertificateHolder(caCert.getEncoded())}, now);
            OCSPResp ocspResp = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basicResp);
            sendBytes(exchange, 200, "application/ocsp-response", ocspResp.getEncoded());
        } catch (Exception e) {
            sendJson(exchange, 500, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private static String toPem(byte[] der, String type) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----";
    }

    private static String readBodyString(HttpExchange ex) throws IOException {
        return new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static Map<String, String> parseSimpleFormOrQuery(String body) {
        Map<String, String> map = new HashMap<>();
        if (body == null || body.isBlank()) return map;
        for (String line : body.split("\n")) {
            int idx = line.indexOf('=');
            if (idx > 0) {
                map.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
            }
        }
        return map;
    }

    private static void sendBytes(HttpExchange ex, int status, String contentType, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(status, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        sendBytes(ex, status, "application/json", json.getBytes(StandardCharsets.UTF_8));
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }
}

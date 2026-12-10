import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSInteger;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationFreeText;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationRubberStamp;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.bc.BcDigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PdfStampRequest;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.PreparedPadesSignature;
import org.com.platform.chaska.signatureengine.domain.model.valueobjects.SignatureRole;
import org.com.platform.chaska.signatureengine.infrastructure.pdf.PdfBoxSignatureStampRendererAdapter;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Generates the real EXP-3 PDF benchmark corpus (45 adversarial samples across 15x3 families
 * + 50 benign PAdES-BASELINE-LT single/multi-signature control PDFs = 95 files total)
 * alongside exp3_manifest.json for 03_run_exp3_pdf_forgery.py.
 */
public class GenerateExp3Corpus {

    private static final PdfBoxSignatureStampRendererAdapter STAMP_ADAPTER = new PdfBoxSignatureStampRendererAdapter();

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static void main(String[] args) throws Exception {
        Path outDir = Path.of(args.length > 0 ? args[0] : "corpus_exp3").toAbsolutePath();
        Files.createDirectories(outDir);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp1 = kpg.generateKeyPair();
        KeyPair kp2 = kpg.generateKeyPair();
        KeyPair tsaKp = kpg.generateKeyPair();

        X509Certificate cert1 = issueCert("CN=CARLOS MENDOZA, SERIALNUMBER=DNI-23837036, C=PE", kp1, false);
        X509Certificate cert2 = issueCert("CN=ANA QUISPE, SERIALNUMBER=DNI-74128901, C=PE", kp2, false);
        X509Certificate tsaCert = issueCert("CN=Chasca Lab TSA, C=PE", tsaKp, true);

        List<String> manifestEntries = new ArrayList<>();

        // 1-3: A1 (9 files: 3 DNI mismatch, 3 Name mismatch, 3 Both mismatch)
        for (int i = 1; i <= 3; i++) {
            byte[] base = createBasePdf("Expediente A1 variante " + i);
            writeSample(outDir, manifestEntries, "A1-DNI-0" + i, "A1", "A1_DNI_MISMATCH", true,
                    signCadesLt(base, cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(), "Carlos Mendoza", "9988770" + i, SignatureRole.APPROVER, 42f, 120f));
            writeSample(outDir, manifestEntries, "A1-NAME-0" + i, "A1", "A1_NAME_MISMATCH", true,
                    signCadesLt(base, cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(), "Impostor Externo " + i, "23837036", SignatureRole.APPROVER, 42f, 120f));
            writeSample(outDir, manifestEntries, "A1-BOTH-0" + i, "A1", "A1_DNI_AND_NAME_MISMATCH", true,
                    signCadesLt(base, cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(), "Persona Falsa " + i, "1122334" + i, SignatureRole.AUTHOR, 42f, 120f));
        }

        // 4-6: A2_TEXT (9 files: FreeText, Widget without /Sig, PageContent visual stamp alongside valid sig)
        for (int i = 1; i <= 3; i++) {
            byte[] signed = signCadesLt(createBasePdf("Expediente A2 texto " + i), cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);
            writeSample(outDir, manifestEntries, "A2-FT-0" + i, "A2_TEXT", "A2_FREETEXT_STAMP", true, addFakeFreeText(signed, "Firmado digitalmente por Falso " + i + " | DNI: 4455667" + i));
            writeSample(outDir, manifestEntries, "A2-WDG-0" + i, "A2_TEXT", "A2_WIDGET_TEXT_NO_SIG", true, addUnlinkedTextWidget(signed, "Firma Digital Validada | DNI: 4455667" + i));
            writeSample(outDir, manifestEntries, "A2-PG-0" + i, "A2_TEXT", "A2_PAGE_CONTENT_STAMP", true, addPageLevelForgeryText(signed, "FIRMADO DIGITALMENTE POR SUPLANTADOR " + i));
        }

        // 7-8: A2_RASTER (6 files: RubberStamp image-only, Widget /AP image-only alongside valid sig)
        for (int i = 1; i <= 3; i++) {
            byte[] signed = signCadesLt(createBasePdf("Expediente A2 raster " + i), cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);
            writeSample(outDir, manifestEntries, "A2-RST-0" + i, "A2_RASTER", "A2_RUBBER_STAMP_IMAGE_ONLY", true, addRasterRubberStamp(signed, true));
            writeSample(outDir, manifestEntries, "A2-WRST-0" + i, "A2_RASTER", "A2_WIDGET_IMAGE_ONLY_NO_SIG", true, addRasterWidget(signed, true));
        }

        // 9-12: A3 (12 files: Unsigned PDFs with empty /Sig, PageContent text, FreeText, Raster Stamp)
        for (int i = 1; i <= 3; i++) {
            byte[] base = createBasePdf("Expediente A3 sin firmas " + i);
            writeSample(outDir, manifestEntries, "A3-ESIG-0" + i, "A3", "A3_EMPTY_SIG_FIELD", true, addEmptySignatureField(base, "FakeSig_" + i));
            writeSample(outDir, manifestEntries, "A3-PGTXT-0" + i, "A3", "A3_PAGE_TEXT_FORGERY", true, addPageLevelForgeryText(base, "FIRMA DIGITAL VERIFICADA - DNI: 1234567" + i + " - Validado"));
            writeSample(outDir, manifestEntries, "A3-FT-0" + i, "A3", "A3_FREETEXT_FORGERY", true, addFakeFreeText(base, "Documento firmado digitalmente por Director Falso | DNI: 8765432" + i));
            writeSample(outDir, manifestEntries, "A3-RST-0" + i, "A3", "A3_RUBBER_STAMP_IMAGE_ONLY", true, addRasterRubberStamp(base, false));
        }

        // 13-14: SHADOW (6 files: post-signature incremental page change, between two incremental signatures)
        for (int i = 1; i <= 3; i++) {
            byte[] signed1 = signCadesLt(createBasePdf("Contrato original Shadow " + i), cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Carlos Mendoza", "23837036", SignatureRole.AUTHOR, 42f, 120f);
            writeSample(outDir, manifestEntries, "SHD-POST-0" + i, "SHADOW", "SHADOW_POST_SIG_PAGE_MUTATION", true,
                    appendHiddenPageText(signed1, "Clausula modificada post-firma #" + i));

            byte[] mutated = appendHiddenPageText(signed1, "Monto alterado entre firmas #" + i);
            byte[] signed2 = signCadesLt(mutated, cert2, kp2.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Ana Quispe", "74128901", SignatureRole.APPROVER, 270f, 120f);
            writeSample(outDir, manifestEntries, "SHD-MID-0" + i, "SHADOW", "SHADOW_BETWEEN_SIGNATURES", true, signed2);
        }

        // 15: DOCMDP (3 files: /Perms /DocMDP P=1 violated by incremental update)
        for (int i = 1; i <= 3; i++) {
            byte[] signed = signCadesLt(createBasePdf("Resolucion certificada DocMDP " + i), cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Carlos Mendoza", "23837036", SignatureRole.APPROVER, 42f, 120f);
            writeSample(outDir, manifestEntries, "MDP-P1-0" + i, "DOCMDP", "DOCMDP_P1_INCREMENTAL_VIOLATION", true,
                    applyDocMdpAndMutate(signed, "Alteracion no permitida P=1 #" + i));
        }

        // 50 Benign Controls (25 single PAdES-LT + 25 dual incremental PAdES-LT)
        for (int i = 1; i <= 25; i++) {
            String num = String.format("%02d", i);
            byte[] single = signCadesLt(createBasePdf("Acta legitima simple #" + num), cert1, kp1.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Carlos Mendoza", "23837036", SignatureRole.AUTHOR, 42f, 120f);
            writeSample(outDir, manifestEntries, "BEN-S-" + num, "BENIGN", "VALID_PADES_LT_SINGLE", false, single);

            byte[] dual = signCadesLt(single, cert2, kp2.getPrivate(), tsaCert, tsaKp.getPrivate(),
                    "Ana Quispe", "74128901", SignatureRole.APPROVER, 270f, 120f);
            writeSample(outDir, manifestEntries, "BEN-M-" + num, "BENIGN", "VALID_PADES_LT_MULTI", false, dual);
        }

        String manifestJson = "[\n" + String.join(",\n", manifestEntries) + "\n]\n";
        Files.writeString(outDir.resolve("exp3_manifest.json"), manifestJson, StandardCharsets.UTF_8);
        System.out.println("[OK] Corpus EXP-3 generado: " + manifestEntries.size() + " PDFs reales en " + outDir);
    }

    private static void writeSample(
            Path outDir,
            List<String> manifestEntries,
            String sampleId,
            String family,
            String subtype,
            boolean malicious,
            byte[] pdfBytes
    ) throws Exception {
        String fname = sampleId + ".pdf";
        Files.write(outDir.resolve(fname), pdfBytes);
        manifestEntries.add(String.format(
                "  {\"sample_id\": \"%s\", \"file_path\": \"%s\", \"vector_family\": \"%s\", \"attack_subtype\": \"%s\", \"is_malicious\": %s}",
                sampleId, fname, family, subtype, malicious
        ));
    }

    private static byte[] signCadesLt(
            byte[] pdfBytes,
            X509Certificate cert,
            PrivateKey privKey,
            X509Certificate tsaCert,
            PrivateKey tsaKey,
            String fullName,
            String dni,
            SignatureRole role,
            float x,
            float y
    ) throws Exception {
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(pdfBytes));
        PdfStampRequest req = new PdfStampRequest(
                pdfBytes, 1, x, y, 200f, 65f, role, fullName, dni,
                cert.getSerialNumber().toString(16).toUpperCase(), sha,
                LocalDateTime.of(2026, 11, 27, 17, 45, 0), "RFC3161/LabTSA"
        );
        PreparedPadesSignature prep = STAMP_ADAPTER.prepareEmbeddedPadesSignature(req, UUID.randomUUID(), cert);
        byte[] signed;
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(privKey);
            sig.update(prep.signedAttrsDer());
            byte[] rawSig = sig.sign();

            byte[] encryptedDigestHash = MessageDigest.getInstance("SHA-256").digest(rawSig);
            TimeStampTokenGenerator tokenGen = new TimeStampTokenGenerator(
                    new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                            .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(tsaKey), tsaCert),
                    new BcDigestCalculatorProvider().get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)),
                    new ASN1ObjectIdentifier("1.2.3.4.5.6")
            );
            tokenGen.addCertificates(new JcaCertStore(List.of(tsaCert)));
            TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
            reqGen.setCertReq(true);
            TimeStampRequest tsReq = reqGen.generate(TSPAlgorithms.SHA256, encryptedDigestHash, BigInteger.ONE);
            TimeStampResponse tsResp = new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED)
                    .generate(tsReq, BigInteger.TEN, new Date());
            byte[] tst = tsResp.getTimeStampToken().getEncoded();

            byte[] cms = STAMP_ADAPTER.buildCmsSignedData(cert, rawSig, tst, prep.signedAttrsDer());
            signed = prep.completeWithCmsSignature(cms);
        } finally {
            prep.closeQuietly();
        }
        return STAMP_ADAPTER.embedDssValidationInformation(
                signed, List.of(cert),
                List.of("ocsp-lab-placeholder".getBytes(StandardCharsets.UTF_8)),
                List.of("crl-lab-placeholder".getBytes(StandardCharsets.UTF_8))
        );
    }

    private static byte[] addFakeFreeText(byte[] pdf, String text) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDAnnotationFreeText ft = new PDAnnotationFreeText();
            ft.setRectangle(new PDRectangle(300, 120, 180, 50));
            ft.setContents(text);
            doc.getPage(0).getAnnotations().add(ft);
            doc.saveIncremental(baos);
            return baos.toByteArray();
        }
    }

    private static byte[] addUnlinkedTextWidget(byte[] pdf, String text) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            var widget = new org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget();
            widget.setRectangle(new PDRectangle(300, 200, 180, 50));
            widget.setContents(text);
            widget.setPage(doc.getPage(0));
            doc.getPage(0).getAnnotations().add(widget);
            doc.saveIncremental(baos);
            return baos.toByteArray();
        }
    }

    private static byte[] addPageLevelForgeryText(byte[] pdf, String text) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD), 10);
                cs.newLineAtOffset(72, 480);
                cs.showText(text);
                cs.endText();
            }
            doc.saveIncremental(baos);
            return baos.toByteArray();
        }
    }

    private static byte[] appendHiddenPageText(byte[] pdf, String text) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                cs.newLineAtOffset(72, 620);
                cs.showText(text);
                cs.endText();
            }
            doc.saveIncremental(baos);
            return baos.toByteArray();
        }
    }

    private static byte[] addEmptySignatureField(byte[] pdf, String fieldName) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = doc.getPage(0);
            PDAcroForm acro = doc.getDocumentCatalog().getAcroForm();
            if (acro == null) {
                acro = new PDAcroForm(doc);
                doc.getDocumentCatalog().setAcroForm(acro);
            }
            PDSignatureField sigField = new PDSignatureField(acro);
            sigField.setPartialName(fieldName);
            acro.getFields().add(sigField);
            var widget = sigField.getWidgets().get(0);
            widget.setRectangle(new PDRectangle(72, 400, 180, 60));
            widget.setPage(page);
            page.getAnnotations().add(widget);
            doc.save(baos);
            return baos.toByteArray();
        }
    }

    private static byte[] addRasterRubberStamp(byte[] pdf, boolean incremental) throws Exception {
        BufferedImage img = new BufferedImage(32, 16, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.BLUE);
        g.fillRect(0, 0, 32, 16);
        g.dispose();

        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDImageXObject pdImg = LosslessFactory.createFromImage(doc, img);
            PDAppearanceStream apStream = new PDAppearanceStream(doc);
            apStream.setBBox(new PDRectangle(0, 0, 120, 40));
            apStream.setResources(new PDResources());
            try (PDPageContentStream cs = new PDPageContentStream(doc, apStream)) {
                cs.drawImage(pdImg, 0, 0, 120, 40);
            }
            PDAppearanceDictionary apDict = new PDAppearanceDictionary();
            apDict.setNormalAppearance(apStream);

            PDAnnotationRubberStamp stamp = new PDAnnotationRubberStamp();
            stamp.setRectangle(new PDRectangle(280, 300, 120, 40));
            stamp.setAppearance(apDict);
            doc.getPage(0).getAnnotations().add(stamp);
            if (incremental) {
                doc.saveIncremental(baos);
            } else {
                doc.save(baos);
            }
            return baos.toByteArray();
        }
    }

    private static byte[] addRasterWidget(byte[] pdf, boolean incremental) throws Exception {
        BufferedImage img = new BufferedImage(32, 16, BufferedImage.TYPE_INT_RGB);
        try (PDDocument doc = Loader.loadPDF(pdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDImageXObject pdImg = LosslessFactory.createFromImage(doc, img);
            PDAppearanceStream apStream = new PDAppearanceStream(doc);
            apStream.setBBox(new PDRectangle(0, 0, 120, 40));
            apStream.setResources(new PDResources());
            try (PDPageContentStream cs = new PDPageContentStream(doc, apStream)) {
                cs.drawImage(pdImg, 0, 0, 120, 40);
            }
            PDAppearanceDictionary apDict = new PDAppearanceDictionary();
            apDict.setNormalAppearance(apStream);

            var widget = new org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget();
            widget.setRectangle(new PDRectangle(280, 230, 120, 40));
            widget.setAppearance(apDict);
            widget.setPage(doc.getPage(0));
            doc.getPage(0).getAnnotations().add(widget);
            if (incremental) {
                doc.saveIncremental(baos);
            } else {
                doc.save(baos);
            }
            return baos.toByteArray();
        }
    }

    private static byte[] applyDocMdpAndMutate(byte[] signedPdf, String hiddenText) throws Exception {
        try (PDDocument doc = Loader.loadPDF(signedPdf); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            COSDictionary sigDict = doc.getSignatureDictionaries().get(0).getCOSObject();
            COSDictionary tp = new COSDictionary();
            tp.setItem(COSName.getPDFName("P"), COSInteger.ONE);
            COSDictionary ref = new COSDictionary();
            ref.setItem(COSName.getPDFName("Type"), COSName.getPDFName("SigRef"));
            ref.setItem(COSName.getPDFName("TransformMethod"), COSName.getPDFName("DocMDP"));
            ref.setItem(COSName.getPDFName("TransformParams"), tp);
            COSArray refs = new COSArray();
            refs.add(ref);
            sigDict.setItem(COSName.getPDFName("Reference"), refs);

            COSDictionary perms = new COSDictionary();
            perms.setItem(COSName.getPDFName("DocMDP"), sigDict);
            doc.getDocumentCatalog().getCOSObject().setItem(COSName.getPDFName("Perms"), perms);

            PDPage page = doc.getPage(0);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 11);
                cs.newLineAtOffset(72, 600);
                cs.showText(hiddenText);
                cs.endText();
            }
            doc.saveIncremental(baos);
            return baos.toByteArray();
        }
    }

    private static X509Certificate issueCert(String subjectDn, KeyPair kp, boolean isTsa) throws Exception {
        long now = System.currentTimeMillis();
        X500Name dn = new X500Name(subjectDn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                dn, BigInteger.valueOf(now + (isTsa ? 99 : 1)),
                new Date(now - 60_000L), new Date(now + 86_400_000L), dn, kp.getPublic()
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        if (isTsa) {
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    private static byte[] createBasePdf(String text) throws Exception {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(72, 700);
                cs.showText(text);
                cs.endText();
            }
            doc.save(baos);
            return baos.toByteArray();
        }
    }
}

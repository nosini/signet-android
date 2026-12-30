// SPDX-License-Identifier: GPL-3.0-or-later
package eu.nosini.signet

import eu.nosini.signet.crypto.Crypto
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import org.bouncycastle.bcpg.UserIDPacket
import org.bouncycastle.openpgp.*
import org.junit.Assert.*
import org.junit.Test
import org.pgpainless.PGPainless
import org.pgpainless.algorithm.CompressionAlgorithm
import org.pgpainless.encryption_signing.EncryptionOptions
import org.pgpainless.encryption_signing.ProducerOptions
import org.pgpainless.key.generation.type.rsa.RsaLength
import org.pgpainless.util.Passphrase

class CryptoTest {
    companion object {
        val modern by lazy { Crypto.generate("Ed Test <ed@example.org>") }
        val rsa by lazy {
            Crypto.secretKey(
                Crypto.pgp.toAsciiArmor(
                    Crypto.pgp
                        .generateKey()
                        .rsaKeyRing("RSA Test <rsa@example.org>", RsaLength._2048)
                )
            )
        }
    }

    @Test
    fun operationsForBothKeyTypes() {
        for (key in listOf(modern, rsa)) {
            val public = Crypto.publicPart(key)
            val message = "Hello Signet\nsecond line\n".toByteArray()
            for (mode in listOf("sign", "encrypt", "both", "detached", "cleartext")) {
                val out = ByteArrayOutputStream()
                val signature =
                    Crypto.produce(
                        message.inputStream(),
                        out,
                        if (mode in listOf("encrypt", "both")) listOf(public) else emptyList(),
                        if (mode == "encrypt") null else key,
                        detached = mode == "detached",
                        cleartext = mode == "cleartext",
                    )
                val plain = ByteArrayOutputStream()
                val metadata =
                    Crypto.consume(
                        (if (mode == "detached") message else out.toByteArray()).inputStream(),
                        plain,
                        listOf(public),
                        if (mode in listOf("encrypt", "both")) listOf(key) else emptyList(),
                        if (mode == "detached") signature else null,
                    )
                assertEquals(mode in listOf("encrypt", "both"), metadata.isEncrypted)
                if (mode != "encrypt") assertTrue("$mode signature", metadata.isVerifiedSigned())
                assertEquals(String(message).trim(), plain.toString().replace("\r", "").trim())
            }
        }
    }

    @Test
    fun compressedMessagesOver32MegabytesDecrypt() {
        val size = 40L * 1024 * 1024
        val encrypted = ByteArrayOutputStream()
        val zeros =
            object : InputStream() {
                var left = size

                override fun read(): Int = if (left-- > 0) 0 else -1

                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (left <= 0) return -1
                    val n = minOf(left, len.toLong()).toInt()
                    b.fill(0, off, off + n)
                    left -= n
                    return n
                }
            }
        val options =
            ProducerOptions.encrypt(EncryptionOptions.get().addRecipient(Crypto.publicPart(modern)))
                .overrideCompressionAlgorithm(CompressionAlgorithm.ZIP)
        Crypto.pgp.generateMessage().onOutputStream(encrypted).withOptions(options).use {
            zeros.copyTo(it)
        }
        assertTrue("message is compressed", encrypted.size() < size / 10)
        var count = 0L
        val counter =
            object : OutputStream() {
                override fun write(b: Int) {
                    count++
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    count += len
                }
            }
        Crypto.consume(encrypted.toByteArray().inputStream(), counter, emptyList(), listOf(modern))
        assertEquals(size, count)
    }

    @Test
    fun directKeySignatureDoesNotCertifyAnInsertedUserId() {
        val public = Crypto.publicPart(modern)
        assertTrue(
            "generated keys carry a direct-key signature",
            public.publicKey.keySignatures.asSequence().any {
                it.signatureType == PGPSignature.DIRECT_KEY
            },
        )
        val primary = public.publicKey.publicKeyPacket.encoded
        val extra = UserIDPacket("Victim <victim@example.org>").encoded
        val rest = public.encoded.let { it.copyOfRange(primary.size, it.size) }
        for (forged in
            listOf(
                Crypto.publicKey(primary + extra + rest),
                Crypto.publicKey(
                    PGPainless.asciiArmor(
                        PGPainless.readKeyRing().publicKeyRing(primary + extra + rest)!!
                    )
                ),
            )) {
            val info = Crypto.pgp.inspect(Crypto.pgp.toCertificate(forged))
            assertEquals(listOf("Ed Test <ed@example.org>"), info.validUserIds)
            assertEquals("Ed Test <ed@example.org>", info.primaryUserId)
        }
        assertArrayEquals(public.encoded, Crypto.publicKey(public.encoded).encoded)
    }

    @Test
    fun protectedImportIsUnprotected() {
        val protected =
            Crypto.secretKey(
                Crypto.pgp.toAsciiArmor(
                    Crypto.pgp
                        .generateKey()
                        .modernKeyRing(
                            "Protected <protected@example.org>",
                            Passphrase.fromPassword("test-passphrase"),
                        )
                )
            )
        assertTrue(Crypto.protected(protected))
        val unlocked = Crypto.unprotect(protected, "test-passphrase")
        assertFalse(Crypto.protected(Crypto.secretKey(Crypto.armor(unlocked))))
        assertEquals(
            Crypto.fingerprint(Crypto.publicPart(protected)),
            Crypto.fingerprint(Crypto.publicPart(unlocked)),
        )
    }

    @Test
    fun tamperedSignatureDoesNotVerify() {
        val public = Crypto.publicPart(modern)
        val signature =
            Crypto.produce(
                "original".byteInputStream(),
                ByteArrayOutputStream(),
                signer = modern,
                detached = true,
            )!!
        val metadata =
            Crypto.consume(
                "changed".byteInputStream(),
                ByteArrayOutputStream(),
                listOf(public),
                detached = signature,
            )
        assertFalse(metadata.isVerifiedSigned())
    }
}

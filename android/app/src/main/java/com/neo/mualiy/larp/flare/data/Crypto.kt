package com.neo.mualiy.larp.flare.data

import android.util.Base64
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom

/** Cloudflare/WireGuard anahtar yardımcıları (BouncyCastle, API 29+ uyumlu). */
object Crypto {
    fun b64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    fun unb64(text: String): ByteArray = Base64.decode(text, Base64.DEFAULT)

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also {
        SecureRandom().nextBytes(it)
    }

    data class KeyPair(val privateKey: String, val publicKey: String)

    /** WireGuard'ın beklediği 32 baytlık Curve25519 anahtar çifti (base64). */
    fun x25519(): KeyPair {
        val private = X25519PrivateKeyParameters(SecureRandom())
        val public = private.generatePublicKey()
        return KeyPair(b64(private.encoded), b64(public.encoded))
    }

    /** Cloudflare kaydı için private/public anahtar çifti. */
    fun newKeyPair(): KeyPair = x25519()
}

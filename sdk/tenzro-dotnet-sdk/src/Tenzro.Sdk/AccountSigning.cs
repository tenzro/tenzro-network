using System;
using System.Security.Cryptography;
using System.Text;

namespace Tenzro.Sdk
{
    /// <summary>
    /// The signature format Tenzro accounts sign with: ML-DSA-65 over the message representative
    /// <c>M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)</c>, where <c>ctx</c> names the protocol the
    /// signature is for, so a signature made for one context does not verify under another. <c>Label</c> is also
    /// the FIPS 204 context string the signature is made under. An account's address derives from its ML-DSA-65
    /// key alone.
    /// </summary>
    public static class AccountSigning
    {
        private static readonly byte[] Prefix = Encoding.ASCII.GetBytes("TenzroSignature2026");
        private static readonly byte[] Label = Encoding.ASCII.GetBytes(LabelText);
        private static readonly byte[] AccountDomain = Encoding.ASCII.GetBytes("tenzro/account");

        /// <summary>The label of the ML-DSA-65 scheme; also its FIPS 204 context string.</summary>
        public const string LabelText = "TENZRO-MLDSA65-SHA512";

        /// <summary>The size of an ML-DSA-65 verifying key.</summary>
        public const int PublicKeySize = 1952;

        /// <summary>The size of an ML-DSA-65 signature.</summary>
        public const int SignatureSize = 3309;

        /// <summary>The message representative <c>M'</c> of <paramref name="message"/> under <paramref name="context"/>.</summary>
        public static byte[] MessageRepresentative(string context, byte[] message)
        {
            if (context is null) throw new ArgumentNullException(nameof(context));
            if (message is null) throw new ArgumentNullException(nameof(message));
            var ctx = Encoding.ASCII.GetBytes(context);
            if (ctx.Length > 255) throw new ArgumentException("a context is at most 255 bytes", nameof(context));
            byte[] ph;
            using (var sha = SHA512.Create()) ph = sha.ComputeHash(message);
            var m = new byte[Prefix.Length + Label.Length + 1 + ctx.Length + ph.Length];
            var at = 0;
            Buffer.BlockCopy(Prefix, 0, m, at, Prefix.Length); at += Prefix.Length;
            Buffer.BlockCopy(Label, 0, m, at, Label.Length); at += Label.Length;
            m[at++] = (byte)ctx.Length;
            Buffer.BlockCopy(ctx, 0, m, at, ctx.Length); at += ctx.Length;
            Buffer.BlockCopy(ph, 0, m, at, ph.Length);
            return m;
        }

        /// <summary>The account address of an ML-DSA-65 key, hex: <c>SHA-256("tenzro/account" || 0x03 || key)[..20]</c>.</summary>
        public static string AccountAddress(byte[] publicKey)
        {
            if (publicKey is null || publicKey.Length != PublicKeySize)
                throw new ArgumentException($"an ML-DSA-65 key is {PublicKeySize} bytes", nameof(publicKey));
            var pre = new byte[AccountDomain.Length + 1 + PublicKeySize];
            Buffer.BlockCopy(AccountDomain, 0, pre, 0, AccountDomain.Length);
            pre[AccountDomain.Length] = 0x03;
            Buffer.BlockCopy(publicKey, 0, pre, AccountDomain.Length + 1, PublicKeySize);
            byte[] h;
            using (var sha = SHA256.Create()) h = sha.ComputeHash(pre);
            var sb = new StringBuilder("0x", 42);
            for (var i = 0; i < 20; i++) sb.Append(h[i].ToString("x2"));
            return sb.ToString();
        }

#if NET10_0_OR_GREATER
        /// <summary>Whether <paramref name="signature"/> is the ML-DSA-65 signature of <paramref name="publicKey"/> over <paramref name="message"/> under <paramref name="context"/>.</summary>
        public static bool Verify(byte[] publicKey, string context, byte[] message, byte[] signature)
        {
            if (publicKey is null || publicKey.Length != PublicKeySize || signature is null || signature.Length != SignatureSize) return false;
            using var key = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, publicKey);
            return key.VerifyData(MessageRepresentative(context, message), signature, Label);
        }
#endif
    }
}

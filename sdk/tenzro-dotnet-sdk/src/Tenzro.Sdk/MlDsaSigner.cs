#if NET10_0_OR_GREATER
using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Tenzro.Sdk
{
    /// <summary>
    /// An ML-DSA-65 account key held in process, made from a 32-byte seed. Derive the seed from a passkey's PRF
    /// output or unseal it with a hardware key (a TPM's P-256 key attests and unseals; it does not sign for the
    /// account), so the passkey or the TPM only unlocks the key. Needs a platform with ML-DSA
    /// (<see cref="MLDsa.IsSupported"/>).
    /// </summary>
    public sealed class MlDsaSigner : ISigner, IDisposable
    {
        private readonly MLDsa _key;

        /// <summary>A signer over <paramref name="key"/>, an ML-DSA-65 key. The signer owns and disposes it.</summary>
        public MlDsaSigner(MLDsa key)
        {
            _key = key ?? throw new ArgumentNullException(nameof(key));
            if (key.Algorithm != MLDsaAlgorithm.MLDsa65) throw new ArgumentException("not an ML-DSA-65 key", nameof(key));
            PublicKey = key.ExportMLDsaPublicKey();
            Address = AccountSigning.AccountAddress(PublicKey);
        }

        /// <summary>The signer of the key of the 32-byte <paramref name="seed"/>.</summary>
        public static MlDsaSigner FromSeed(byte[] seed)
        {
            if (seed is null || seed.Length != 32) throw new ArgumentException("an ML-DSA-65 seed is 32 bytes", nameof(seed));
            return new MlDsaSigner(MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed));
        }

        /// <inheritdoc/>
        public byte[] PublicKey { get; }

        /// <inheritdoc/>
        public string Address { get; }

        /// <inheritdoc/>
        public Task<AccountSignature> SignAsync(string context, byte[] message, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var m = AccountSigning.MessageRepresentative(context, message);
            var sig = _key.SignData(m, System.Text.Encoding.ASCII.GetBytes(AccountSigning.LabelText));
            return Task.FromResult(new AccountSignature(sig));
        }

        /// <inheritdoc/>
        public void Dispose() => _key.Dispose();
    }
}
#endif

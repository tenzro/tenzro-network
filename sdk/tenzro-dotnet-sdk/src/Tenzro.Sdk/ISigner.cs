using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Tenzro.Sdk
{
    /// <summary>A key that signs for a Tenzro account (<see cref="AccountSigning"/>).</summary>
    public interface ISigner
    {
        /// <summary>The account's ML-DSA-65 public key (1952 bytes).</summary>
        byte[] PublicKey { get; }

        /// <summary>The account address the key derives (<see cref="AccountSigning.AccountAddress"/>).</summary>
        string Address { get; }

        /// <summary>Signs <paramref name="message"/> for <paramref name="context"/>.</summary>
        Task<AccountSignature> SignAsync(string context, byte[] message, CancellationToken cancellationToken = default);
    }

    /// <summary>An account signature: the ML-DSA-65 signature and, on a root object, the SLH-DSA-SHAKE-192s one.</summary>
    public sealed class AccountSignature
    {
        /// <summary>Creates a signature from its legs.</summary>
        public AccountSignature(byte[] mlDsa, byte[]? slhDsa = null)
        {
            MlDsa = mlDsa ?? throw new ArgumentNullException(nameof(mlDsa));
            SlhDsa = slhDsa;
        }

        /// <summary>The ML-DSA-65 signature over <c>M'</c> (3309 bytes).</summary>
        public byte[] MlDsa { get; }

        /// <summary>The SLH-DSA-SHAKE-192s signature (16224 bytes), when the object needs one.</summary>
        public byte[]? SlhDsa { get; }

        /// <summary>The wire form: <c>{"ml_dsa":"hex"[,"slh_dsa":"hex"]}</c>.</summary>
        public string ToJson()
        {
            static string Hex(byte[] b)
            {
                var sb = new StringBuilder(b.Length * 2);
                foreach (var x in b) sb.Append(x.ToString("x2"));
                return sb.ToString();
            }
            var json = "{\"ml_dsa\":\"" + Hex(MlDsa) + "\"";
            if (SlhDsa is not null) json += ",\"slh_dsa\":\"" + Hex(SlhDsa) + "\"";
            return json + "}";
        }
    }
}

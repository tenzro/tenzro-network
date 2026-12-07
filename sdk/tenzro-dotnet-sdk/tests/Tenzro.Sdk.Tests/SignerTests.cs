using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Tenzro.Sdk;
using Xunit;

namespace Tenzro.Sdk.Tests
{
    /// <summary>The signature format and the software signer, held to the shared signing vectors.</summary>
    public class SignerTests
    {
        /// <summary>The vector file's lines, split on <c>|</c>, by their first field.</summary>
        private static readonly ILookup<string, string[]> Lines =
            File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "vectors", "signing.txt"))
                .Where(l => l.Length > 0 && !l.StartsWith('#'))
                .Select(l => l.Split('|'))
                .ToLookup(f => f[0], f => f.Skip(1).ToArray());

        private static byte[] Hex(string h) => Convert.FromHexString(h);

        [Fact]
        public void The_message_representative_matches_every_vector()
        {
            Assert.NotEmpty(Lines["representative"]);
            foreach (var f in Lines["representative"])
                Assert.Equal(Hex(f[2]), AccountSigning.MessageRepresentative(f[0], Hex(f[1])));
        }

        [Fact]
        public void The_account_address_matches_every_vector()
        {
            Assert.NotEmpty(Lines["account"]);
            foreach (var f in Lines["account"])
                Assert.Equal("0x" + f[1][..40], AccountSigning.AccountAddress(Hex(f[0])));
        }

        [Fact]
        public void A_key_that_is_not_an_ml_dsa_key_names_no_account() =>
            Assert.Throws<ArgumentException>(() => AccountSigning.AccountAddress(new byte[64]));

        /// <summary>One of an update vector's signatures is the ML-DSA-65 release key's, made by another implementation.</summary>
        [Fact]
        public void An_ml_dsa_signature_made_elsewhere_verifies_under_its_own_context_only()
        {
            var vectors = Lines["update"].Where(f => f[5] == "ok").ToList();
            Assert.NotEmpty(vectors);
            foreach (var f in vectors)
            {
                var key = Hex(f[0]);
                var payload = Convert.FromBase64String(Regex.Match(f[4], "\"payload\":\"([^\"]*)\"").Groups[1].Value);
                var message = Encoding.ASCII.GetBytes("tenzro-update/3\ntargets\n").Concat(payload).ToArray();
                var sigs = Regex.Matches(f[4], "\"sig\":\"([0-9a-f]*)\"").Select(m => Hex(m.Groups[1].Value))
                    .Where(s => s.Length == AccountSigning.SignatureSize).ToList();
                Assert.Contains(sigs, s => VerifyUnder(key, Encoding.ASCII.GetBytes("tenzro/update/ml-dsa"), message, s));
                Assert.DoesNotContain(sigs, s => VerifyUnder(key, Encoding.ASCII.GetBytes(AccountSigning.LabelText), message, s));
            }
        }

        private static bool VerifyUnder(byte[] key, byte[] fipsContext, byte[] message, byte[] signature)
        {
            using var k = System.Security.Cryptography.MLDsa.ImportMLDsaPublicKey(System.Security.Cryptography.MLDsaAlgorithm.MLDsa65, key);
            return k.VerifyData(message, signature, fipsContext);
        }

        [Fact]
        public async Task The_software_signer_makes_the_ml_dsa_signature_of_its_account()
        {
            using var signer = MlDsaSigner.FromSeed(Enumerable.Repeat((byte)7, 32).ToArray());
            Assert.Equal(AccountSigning.PublicKeySize, signer.PublicKey.Length);
            Assert.Equal(AccountSigning.AccountAddress(signer.PublicKey), signer.Address);
            var message = new byte[] { 1, 2, 3 };
            var sig = await signer.SignAsync("tenzro/signed-message", message);
            Assert.Null(sig.SlhDsa);
            Assert.Equal(AccountSigning.SignatureSize, sig.MlDsa.Length);
            Assert.True(AccountSigning.Verify(signer.PublicKey, "tenzro/signed-message", message, sig.MlDsa));
            Assert.False(AccountSigning.Verify(signer.PublicKey, "tenzro/tx", message, sig.MlDsa));
        }

        [Fact]
        public void The_signature_json_carries_the_ml_dsa_leg_and_optionally_the_slh_dsa_leg()
        {
            Assert.Equal("{\"ml_dsa\":\"01ab\"}", new AccountSignature(new byte[] { 1, 0xab }).ToJson());
            Assert.Equal("{\"ml_dsa\":\"01\",\"slh_dsa\":\"02\"}", new AccountSignature(new byte[] { 1 }, new byte[] { 2 }).ToJson());
        }
    }
}

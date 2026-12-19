using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace BmwIstaBridge
{
    /// <summary>
    /// Scoped HMAC-SHA256 write-authorization verifier and non-evicting single-use reqId replay cache.
    /// </summary>
    internal sealed class WorkerAuthHmac
    {
        // Hard upper bound on non-evicting single-use HMAC reqId replay cache (fail-closed if ever exceeded)
        private const int MaxReplayCacheEntries = 250000;

        private readonly string _authToken;
        private readonly bool _allowDirectWrites;
        private readonly object _replayLock = new object();
        private readonly HashSet<string> _usedReqIds = new HashSet<string>(StringComparer.Ordinal);

        internal WorkerAuthHmac(string authToken, bool allowDirectWrites = false)
        {
            _authToken = (authToken ?? "").Trim();
            _allowDirectWrites = allowDirectWrites;
        }

        internal bool IsWriteAuthorized(string reqId, string scope, string planHash, string suppliedSig, string legacyToken)
        {
            if (string.IsNullOrEmpty(_authToken))
            {
                // Standalone launch without bridge session token: strict read-only unless explicitly opted in
                return _allowDirectWrites;
            }
            string rid = (reqId ?? "").Trim();
            string ph = (planHash ?? "").Trim().ToLowerInvariant();
            string sig = (suppliedSig ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(rid) || string.IsNullOrEmpty(sig))
                return false;
            // Reject delimiter smuggling in HMAC canonical fields
            if (rid.IndexOf('|') >= 0 || ph.IndexOf('|') >= 0)
                return false;

            string expectedSig = ComputeHmacSha256Hex(_authToken, $"{rid}|{scope ?? ""}|{ph}");
            if (!FixedTimeEquals(expectedSig, sig))
                return false;

            // Reject replayed reqIds permanently (non-evicting cache; fail-closed if hard cap is ever reached)
            lock (_replayLock)
            {
                if (_usedReqIds.Count >= MaxReplayCacheEntries)
                    return false;
                if (!_usedReqIds.Add(rid))
                    return false;
            }
            return true;
        }

        internal static string ComputeHmacSha256Hex(string secret, string message)
        {
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        internal static string ComputeSha256Hex(byte[] bytes)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(bytes ?? new byte[0]);
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        internal static string ComputeSha256Hex(string text)
        {
            return ComputeSha256Hex(Encoding.UTF8.GetBytes(text ?? ""));
        }

        internal static bool FixedTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }
}

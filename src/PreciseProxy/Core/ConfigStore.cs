using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;

namespace PreciseProxy.Core
{
    [DataContract]
    public sealed class AppConfig
    {
        [DataMember(Order = 0)] public List<ProxyProfile> Proxies { get; set; } = new List<ProxyProfile>();
        [DataMember(Order = 1)] public List<TunnelRule> SavedRules { get; set; } = new List<TunnelRule>();
        [DataMember(Order = 2)] public bool BypassLan { get; set; } = true;
        [DataMember(Order = 3)] public bool MinimizeToTray { get; set; } = true;
        [DataMember(Order = 4)] public Guid LastProxyId { get; set; }

        [OnDeserializing]
        private void OnDeserializing(StreamingContext _)
        {
            Proxies = new List<ProxyProfile>();
            SavedRules = new List<TunnelRule>();
            BypassLan = true;
            MinimizeToTray = true;
        }
    }

    public static class ConfigStore
    {
        public static string Directory =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PreciseProxy");

        public static string FilePath => Path.Combine(Directory, "config.json");

        private static DataContractJsonSerializer Serializer() =>
            new DataContractJsonSerializer(typeof(AppConfig), new DataContractJsonSerializerSettings { UseSimpleDictionaryFormat = true });

        public static AppConfig Load()
        {
            try
            {
                if (!File.Exists(FilePath)) return new AppConfig();
                using (var fs = File.OpenRead(FilePath))
                {
                    var cfg = (AppConfig)Serializer().ReadObject(fs);
                    if (cfg.Proxies == null) cfg.Proxies = new List<ProxyProfile>();
                    if (cfg.SavedRules == null) cfg.SavedRules = new List<TunnelRule>();
                    return cfg;
                }
            }
            catch
            {
                // Corrupt file: keep a copy and start fresh rather than crash.
                try { File.Copy(FilePath, FilePath + ".bak", true); } catch { }
                return new AppConfig();
            }
        }

        public static void Save(AppConfig cfg)
        {
            System.IO.Directory.CreateDirectory(Directory);
            var tmp = FilePath + ".tmp";
            using (var fs = File.Create(tmp))
            using (var writer = JsonReaderWriterFactory.CreateJsonWriter(fs, Encoding.UTF8, true, true, "  "))
            {
                Serializer().WriteObject(writer, cfg);
                writer.Flush();
            }
            if (File.Exists(FilePath)) File.Replace(tmp, FilePath, null);
            else File.Move(tmp, FilePath);
        }
    }

    internal static class Secrets
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("PreciseProxy.v1");

        public static string Protect(string plain)
        {
            if (string.IsNullOrEmpty(plain)) return "";
            var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Entropy, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(data);
        }

        public static string Unprotect(string b64)
        {
            if (string.IsNullOrEmpty(b64)) return "";
            try
            {
                var data = ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(data);
            }
            catch
            {
                return "";
            }
        }
    }
}

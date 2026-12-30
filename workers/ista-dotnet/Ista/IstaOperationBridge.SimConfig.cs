using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace BmwIstaBridge
{
    public sealed partial class IstaOperationBridge
    {
        private static bool IsSimulationConfigDict(Dictionary<string, object> root)
        {
            if (root == null) return false;
            bool hasConfigKey = false;
            bool hasResultKey = false;
            foreach (var kv in root)
            {
                string kl = (kv.Key ?? "").ToLowerInvariant();
                if (kl == "vehiclesactions" || kl == "globalactions")
                    hasConfigKey = true;
                else if (kl == "ecus" || kl == "dtcs" || kl == "faults" || kl == "status"
                         || kl == "vehicletest" || kl == "test_plan" || kl == "testplan" || kl == "test_plan_items"
                         || kl == "measure_plan" || kl == "measureplan" || kl == "measure_plan_items")
                    hasResultKey = true;
            }
            // Do not reject a diagnostic result report just because it also carries GlobalActions (#430)
            return hasConfigKey && !hasResultKey;
        }

        private static bool IsSimulationConfigJson(string path, FileInfo fi)
        {
            if (fi == null || !fi.Extension.Equals(".json", StringComparison.OrdinalIgnoreCase)) return false;
            if (fi.Length <= 0 || fi.Length > 2 * 1024 * 1024) return false;
            try
            {
                string raw;
                using (var fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                {
                    raw = sr.ReadToEnd();
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };
                if (ser.DeserializeObject(raw) is Dictionary<string, object> root)
                    return IsSimulationConfigDict(root);
            }
            catch { }
            return false;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Xml.Linq;

namespace BmwIstaBridge
{
    // The report that ISTA itself writes: RG_TRANS_<VIN><time>.xml with the serialized vehicle. It names the ECUs, the faults and the
    // info memory, but holds no status of the run, of an ABL or of a service step.
    public sealed partial class IstaOperationBridge
    {
        private const string VehicleReportPrefix = "RG_TRANS_";
        private const string NoStepProofNote =
            "ISTA finished and wrote its vehicle report (RG_TRANS_*.xml), but this ISTA version does not record there which ABL or service step ran " +
            "or how it ended. The bridge can therefore not confirm the result, and the bus stays locked. Check on the vehicle: read the fault " +
            "memory and the status or identification of the ECUs this procedure addresses, and look at the ISTA protocol. Then release the lock " +
            "with vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True). Do not simply repeat the run.";

        /// <summary>
        /// What makes RG_TRANS_*.xml a proof that a read-only run reached its end: ISTA writes it when FinalizeTestAction closes the
        /// operation. Never built for a mutating run, because the report says nothing about what was changed.
        /// </summary>
        internal sealed class VehicleReportProof
        {
            public string ExpectedVin = "";
            // A run that talks to the car proves nothing when not a single ECU answered.
            public bool NeedsAnsweringEcu;
            public string Refusal = "";
        }

        private static VehicleReportProof BuildVehicleReportProof(object parsedConfigObj, string configText, string expectedVin, bool actionSkipped)
        {
            var vins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectConfigVins(parsedConfigObj, vins, new List<string>(), 0);
            if (IsValidFullVin17(expectedVin, out string expected)) vins.Add(expected);
            var proof = new VehicleReportProof
            {
                NeedsAnsweringEcu = configText.IndexOf("\"VehicleIdentificationAndTestAction\"", StringComparison.OrdinalIgnoreCase) >= 0
                    || configText.IndexOf("\"VehicleIdentificationAction\"", StringComparison.OrdinalIgnoreCase) >= 0
            };
            if (actionSkipped)
                proof.Refusal = "TestAutomation skipped an action of the plan ('cannot be executed') and stopped there";
            else if (vins.Count != 1)
                proof.Refusal = vins.Count == 0 ? "the VIN of the vehicle was not known before the run" : "the run was planned for more than one VIN";
            else
                proof.ExpectedVin = vins.First();
            return proof;
        }

        /// <summary>TestAutomation ends the action list without any error when an action cannot run (ActionHandler.ExecuteAction).</summary>
        private static bool LineIndicatesSkippedAction(string line)
        {
            return line != null && line.IndexOf("] INFO: Action '", StringComparison.OrdinalIgnoreCase) >= 0
                && line.IndexOf("cannot be executed", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsVehicleReport(XElement root, string path)
        {
            return root.Name.LocalName == "Vehicle" && Path.GetFileName(path).StartsWith(VehicleReportPrefix, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Returns why this vehicle report proves nothing for the run, or "" when it does.</summary>
        private static string VehicleReportObjection(VehicleReportProof proof, ReportAccumulator report)
        {
            if (proof.Refusal.Length > 0) return proof.Refusal;
            if (!string.Equals(report.VehicleReportVin, proof.ExpectedVin, StringComparison.OrdinalIgnoreCase))
                return $"the vehicle report is for VIN '{report.VehicleReportVin}' instead of '{proof.ExpectedVin}'";
            if (proof.NeedsAnsweringEcu && !report.AnyEcuAnswered)
                return "no ECU answered according to the vehicle report";
            return "";
        }

        /// <summary>
        /// Fault code as ISTA shows it. BMW writes F_ORT as a decimal number and next to it Id, the key of the ISTA database, which must
        /// never be shown as the code. Other reports carry a ready hexadecimal code.
        /// </summary>
        private static string GetXmlDtcCode(XElement el)
        {
            bool bmwEntry = el.Elements().Any(c =>
                c.Name.LocalName == "F_ORT" || c.Name.LocalName == "F_ORT_TEXT" || c.Name.LocalName == "dtcId" || c.Name.LocalName == "FcId");
            if (!bmwEntry)
                return GetXmlField(el, "CODE", "ID", "HEX", "DTC_CODE", "FEHLER_ORT", "F_ORT_NR");
            string raw = GetXmlField(el, "F_ORT", "F_ORT_NR");
            if (long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out long number))
                return number > 0 ? number.ToString(number > 0xFFFF ? "X6" : "X4", CultureInfo.InvariantCulture) : "";
            return raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? raw.Substring(2).ToUpperInvariant() : raw;
        }

        /// <summary>
        /// Diagnostic address. The vehicle report of ISTA holds it as a decimal number (18 = DME), which would read as another ECU, so it
        /// is converted; -1 means unknown.
        /// </summary>
        private static string GetXmlEcuAddress(XElement el, bool vehicleReport)
        {
            string raw = GetXmlField(el, "ID_SG_ADR", "ADDRESS", "DIAG_ADDR", "BUS_ADDR");
            if (!vehicleReport || !long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long number)) return raw;
            return number < 0 ? "" : "0x" + number.ToString("X2", CultureInfo.InvariantCulture);
        }

        private static bool HasAncestor(XElement el, string localName)
        {
            return el.Ancestors().Any(a => a.Name.LocalName.Equals(localName, StringComparison.OrdinalIgnoreCase));
        }
    }
}

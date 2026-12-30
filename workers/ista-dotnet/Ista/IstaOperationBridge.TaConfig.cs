using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace BmwIstaBridge
{
    public sealed partial class IstaOperationBridge
    {
        private static readonly HashSet<string> PostFinalizeActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CompareAction", "ComparePsdzServicesAction", "SearchAction", "GenerateReportAction", "GenerateVehicleReportAction", "ZipResultAction"
        };

        private readonly object _taActionsLock = new object();
        private HashSet<string> _cachedTaActions;
        private bool _taActionsProbed;

        private sealed class TaActionDiscoveryProxy : MarshalByRefObject
        {
            public string[] DiscoverActionNames(string istaReleaseDir)
            {
                var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (string.IsNullOrWhiteSpace(istaReleaseDir) || !Directory.Exists(istaReleaseDir))
                    return new string[0];

                ResolveEventHandler resolver = (sender, ev) =>
                {
                    try
                    {
                        string shortName = new AssemblyName(ev.Name).Name;
                        foreach (string ext in new[] { ".dll", ".exe" })
                        {
                            var p = Path.Combine(istaReleaseDir, shortName + ext);
                            if (File.Exists(p)) return Assembly.ReflectionOnlyLoadFrom(p);
                        }
                    }
                    catch { }
                    try { return Assembly.ReflectionOnlyLoad(ev.Name); } catch { }
                    return null;
                };

                AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve += resolver;
                try
                {
                    foreach (string fileName in new[] { "TestAutomation.exe", "TestAutomationCore.dll", "TestAutomation.Core.dll" })
                    {
                        string fullPath = Path.Combine(istaReleaseDir, fileName);
                        if (!File.Exists(fullPath)) continue;
                        try
                        {
                            var asm = Assembly.ReflectionOnlyLoadFrom(fullPath);
                            IEnumerable<Type> loadedTypes;
                            try { loadedTypes = asm.GetTypes(); }
                            catch (ReflectionTypeLoadException rtle) { loadedTypes = (rtle.Types ?? new Type[0]).Where(t => t != null); }
                            foreach (var t in loadedTypes)
                            {
                                if (t != null && !t.IsAbstract && t.Name.EndsWith("Action", StringComparison.Ordinal))
                                    found.Add(t.Name);
                            }
                        }
                        catch { }
                    }
                }
                finally
                {
                    AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve -= resolver;
                }
                return found.ToArray();
            }
        }

        private HashSet<string> GetSupportedTestAutomationActions()
        {
            lock (_taActionsLock)
            {
                if (_taActionsProbed)
                    return _cachedTaActions;
                _taActionsProbed = true;

                if (string.IsNullOrWhiteSpace(_releaseDir) || !Directory.Exists(_releaseDir))
                {
                    _cachedTaActions = null;
                    return null;
                }

                bool anyTaFile =
                    File.Exists(Path.Combine(_releaseDir, "TestAutomation.exe")) ||
                    File.Exists(Path.Combine(_releaseDir, "TestAutomationCore.dll")) ||
                    File.Exists(Path.Combine(_releaseDir, "TestAutomation.Core.dll"));
                if (!anyTaFile)
                {
                    _cachedTaActions = null;
                    return null;
                }

                AppDomain child = null;
                try
                {
                    var setup = new AppDomainSetup
                    {
                        ApplicationBase = AppDomain.CurrentDomain.BaseDirectory,
                        ConfigurationFile = AppDomain.CurrentDomain.SetupInformation.ConfigurationFile
                    };
                    child = AppDomain.CreateDomain("TaActionDiscover_" + Guid.NewGuid().ToString("N"), null, setup);
                    var proxy = (TaActionDiscoveryProxy)child.CreateInstanceFromAndUnwrap(
                        typeof(TaActionDiscoveryProxy).Assembly.Location,
                        typeof(TaActionDiscoveryProxy).FullName);
                    string[] names = proxy.DiscoverActionNames(_releaseDir);
                    if (names != null && names.Length > 0)
                    {
                        _cachedTaActions = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
                    }
                }
                catch
                {
                    _cachedTaActions = null;
                }
                finally
                {
                    if (child != null)
                    {
                        try { AppDomain.Unload(child); } catch { }
                    }
                }
                return _cachedTaActions;
            }
        }

        private static bool SupportsTaAction(HashSet<string> discoveredActions, string actionName, bool defaultWhenUnknown)
        {
            if (discoveredActions == null || discoveredActions.Count == 0)
                return defaultWhenUnknown;
            return discoveredActions.Contains(actionName);
        }

        /// <summary>
        /// Builds a schema-exact ISTA TestAutomation SimulationConfig JSON matching the installed
        /// TestAutomation.exe / TestAutomationCore.dll / TestAutomation.Core.dll action catalog.
        /// Supported workflows: vin_ident_and_test, calculate_test_plan, calculate_measure_plan, execute_abl, vin_lookup_offline, zip_results.
        /// Conditionally emits ConfigurationChangeAction, SearchAction, and GenerateReportAction (falling back to GenerateVehicleReportAction on ISTA 4.39.20).
        /// </summary>
        public Dictionary<string, object> BuildTestAutomationConfig(
            string workflow,
            string vin = "",
            string enetIp = "",
            string interfaceType = "ENET",
            string outConfigPath = "",
            string resultDir = "",
            List<object> extraActions = null,
            string ablName = "",
            List<Dictionary<string, object>> interactionResponses = null,
            bool defaultResponse = false)
        {
            string wf = string.IsNullOrWhiteSpace(workflow) ? "vin_ident_and_test" : workflow.Trim().ToLowerInvariant();
            string cleanVin = (vin ?? "").Trim().ToUpperInvariant();
            if (!string.IsNullOrEmpty(cleanVin) && (!Regex.IsMatch(cleanVin, "^[A-HJ-NPR-Z0-9]{17}$") || cleanVin.Distinct().Count() <= 1))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid VIN '{vin}': expected 17-character alphanumeric BMW VIN (excluding I, O, Q and placeholder repeats)."
                };
            }
            string cleanEnetIp = NormalizeHostOnlyForTaConfig(enetIp);
            if (!string.IsNullOrWhiteSpace(enetIp) && string.IsNullOrEmpty(cleanEnetIp))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid enet_ip / gateway host '{enetIp}': expected valid IPv4/IPv6 address or hostname."
                };
            }
            string iface = string.IsNullOrWhiteSpace(interfaceType) ? "ENET" : interfaceType.Trim().ToUpperInvariant();

            string resolvedResultDir = string.IsNullOrWhiteSpace(resultDir)
                ? Path.Combine(Path.GetTempPath(), "bmw-ai-bridge-ta", wf + "_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss_fff") + "_" + Guid.NewGuid().ToString("N").Substring(0, 6))
                : resultDir.Trim();

            string resolvedConfigPath = string.IsNullOrWhiteSpace(outConfigPath)
                ? Path.Combine(resolvedResultDir, "simulation_config.json")
                : outConfigPath.Trim();

            if ((outConfigPath ?? "").IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                (resultDir ?? "").IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                resolvedConfigPath.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                resolvedResultDir.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Invalid control characters or quotes in output paths." };
            }
            if (HasUnsafePathSyntax(resolvedConfigPath) || HasUnsafePathSyntax(resolvedResultDir))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Unsafe path syntax (UNC, device path, reserved Windows device name, drive-relative, '..', or NTFS ADS ':') is not allowed in output paths." };
            }
            if (!resolvedConfigPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "out_config_path must end with .json" };
            }
            if (!IsPathUnderAllowedWriteRoots(resolvedConfigPath) || !IsPathUnderAllowedWriteRoots(resolvedResultDir))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = "out_config_path and result_dir must be drive-rooted absolute paths under the bridge exports directory, %TEMP%, or ISTA protocols directory."
                };
            }
            resolvedResultDir = Path.GetFullPath(resolvedResultDir);
            resolvedConfigPath = Path.GetFullPath(resolvedConfigPath);

            var globalActions = new List<Dictionary<string, object>>();
            var vehicleActions = new List<Dictionary<string, object>>();
            var buildWarnings = new List<string>();

            var supportedTaActions = GetSupportedTestAutomationActions();
            bool supportsConfigChange = SupportsTaAction(supportedTaActions, "ConfigurationChangeAction", true);
            bool supportsSearch = SupportsTaAction(supportedTaActions, "SearchAction", true);
            bool supportsDirectAblExecution = supportedTaActions != null && supportedTaActions.Any(
                a => a.IndexOf("Abl", StringComparison.OrdinalIgnoreCase) >= 0
                  || a.Equals("ExecuteTestModuleAction", StringComparison.OrdinalIgnoreCase)
                  || a.Equals("RunTestModuleAction", StringComparison.OrdinalIgnoreCase));
            bool supportsGenerateReport = SupportsTaAction(supportedTaActions, "GenerateReportAction", true);
            bool supportsGenerateVehicleReport = SupportsTaAction(supportedTaActions, "GenerateVehicleReportAction", false);
            // GenerateReportAction reads this page. Without it the action fails, and TestAutomation drops every action after it.
            bool reportPageMissing = supportedTaActions != null && supportsGenerateReport
                && !File.Exists(Path.Combine(_releaseDir, "XmlComparers", "TemplatePage.html"));
            string reportActionName = supportsGenerateReport
                ? (reportPageMissing ? null : "GenerateReportAction")
                : (supportsGenerateVehicleReport ? "GenerateVehicleReportAction" : null);

            if (reportPageMissing && extraActions != null)
                extraActions = extraActions.Where(a => !IsGenerateReportExtraAction(a)).ToList();
            if (reportPageMissing)
                buildWarnings.Add("This ISTA installation has no XmlComparers\\TemplatePage.html, which GenerateReportAction needs; left GenerateReportAction out so that the following actions still run.");

            bool needsVci = wf != "vin_lookup_offline" && wf != "zip_results";
            if (needsVci)
            {
                string mappedIface;
                bool isEnetIface = false;
                bool isIcomIface = false;
                if (iface == "ENET" || iface == "ETHERNET" || iface == "DOIP" || iface == "ENET_LOCAL" || iface == "ENET_DIRECT")
                {
                    mappedIface = "enet";
                    isEnetIface = true;
                }
                else if (iface == "ICOM" || iface == "ICOM_ENET" || iface == "ICOM_DIRECT" || iface == "ICOM_P" || iface == "ICOM_DCAN" || iface == "ICOM_D" || iface == "ICOM_VCPI" || iface == "ICOM_DOIP")
                {
                    mappedIface = "icom";
                    isIcomIface = true;
                }
                else if (iface == "EDIABAS" || iface == "DCAN" || iface == "KDCAN" || iface == "K+DCAN" || iface == "KCAN" || iface == "OBD" || iface == "STD:OBD" || iface == "OMITEC" || iface == "SERIAL")
                {
                    mappedIface = "ediabas";
                }
                else
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = $"Unsupported interface '{iface}' for TestAutomation. Supported: ENET, ETHERNET, DOIP, ICOM, ICOM_DOIP, ICOM_VCPI, ICOM_DCAN, DCAN, KDCAN, KCAN, STD:OBD, OMITEC, SERIAL, EDIABAS"
                    };
                }

                if (supportsConfigChange)
                {
                    var cfgPairs = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_DefaultInterfaceType", ["Value"] = mappedIface },
                        new Dictionary<string, object> { ["Key"] = "BMW.Rheingold.ApiMode", ["Value"] = "true" },
                        new Dictionary<string, object> { ["Key"] = "BMW.Rheingold.ApiMode.DefaultDirectoryForSavingFiles", ["Value"] = resolvedResultDir }
                    };
                    if (isEnetIface)
                    {
                        cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "OPAPI.UseNetworkVehicleConnections", ["Value"] = "true" });
                        if (!string.IsNullOrEmpty(cleanEnetIp))
                            cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_EnetIp", ["Value"] = cleanEnetIp });
                    }
                    else if (isIcomIface)
                    {
                        cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "OPAPI.UseNetworkVehicleConnections", ["Value"] = "true" });
                        if (!string.IsNullOrEmpty(cleanEnetIp))
                            cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_IcomIp", ["Value"] = cleanEnetIp });
                    }

                    vehicleActions.Add(new Dictionary<string, object>
                    {
                        ["Name"] = "ConfigurationChangeAction",
                        ["Parameters"] = new Dictionary<string, object>
                        {
                            ["RestartFzgSimulation"] = false,
                            ["Configuration"] = cfgPairs
                        }
                    });
                }
                else
                {
                    buildWarnings.Add(
                        "Installed TestAutomation.exe does not support ConfigurationChangeAction (e.g. ISTA+ 4.39.20 Standalone); omitted ConfigurationChangeAction — configure VCI interface in ISTAGUI.exe.config / EDIABAS.INI."
                    );
                }
            }

            string description;
            try
            {
            switch (wf)
            {
                case "vin_ident_and_test":
                    description = "Vehicle identification and full ECU/DTC vehicle test";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                case "calculate_test_plan":
                    description = "Vehicle identification, test, and diagnostic test plan calculation";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateTestPlanAction", null));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                case "calculate_measure_plan":
                    description = "Vehicle identification, test, and PSdZ measure plan calculation";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    globalActions.Add(MakeAction("PsdzGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateMeasurePlanAction", null));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                case "vin_lookup_offline":
                    if (string.IsNullOrEmpty(cleanVin))
                        return new Dictionary<string, object> { ["ok"] = false, ["error"] = "vin is required for workflow 'vin_lookup_offline'" };
                    description = "Offline vehicle identification by 17-char VIN";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationByVinAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin
                    }));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                case "execute_abl":
                    if (string.IsNullOrWhiteSpace(ablName))
                        return new Dictionary<string, object> { ["ok"] = false, ["error"] = "abl_name is required for workflow 'execute_abl'" };
                    description = $"ISTA TestAutomation therapyplan search & report workflow for ABL '{ablName.Trim()}' (SearchAction searches generated reports; does not directly launch arbitrary ABL DLLs)";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    {
                        var interactionItems = new List<Dictionary<string, object>>();
                        if (interactionResponses != null)
                        {
                            foreach (var resp in interactionResponses)
                            {
                                if (resp == null) continue;
                                interactionItems.Add(new Dictionary<string, object>
                                {
                                    ["Id"] = Guid.NewGuid().ToString(),
                                    ["ContainsText"] = resp.ContainsKey("contains_text") && resp["contains_text"] != null ? resp["contains_text"].ToString() : "",
                                    ["Question"] = resp.ContainsKey("question") && resp["question"] != null ? resp["question"].ToString() : "",
                                    ["Answer"] = resp.ContainsKey("answer") && resp["answer"] != null ? resp["answer"].ToString() : ""
                                });
                            }
                        }
                        vehicleActions.Add(MakeAction("InteractionDataAction", new Dictionary<string, object>
                        {
                            ["DefaultResponse"] = defaultResponse,
                            ["InteractionData"] = interactionItems
                        }));
                    }
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateTestPlanAction", null));
                    // Per BMW TestAutomation.exe IsPreconditionPreserved, FinalizeTestAction must precede
                    // SearchAction, GenerateReportAction / GenerateVehicleReportAction, CompareAction, ComparePsdzServicesAction, and ZipResultAction!
                    SplitExtraActions(extraActions, out var ablPreExtras, out var ablPostExtras);
                    AppendExtraActions(vehicleActions, ablPreExtras, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    vehicleActions.Add(MakeAction("FinalizeTestAction", null));
                    if (supportsSearch)
                    {
                        vehicleActions.Add(MakeAction("SearchAction", new Dictionary<string, object>
                        {
                            ["SearchData"] = new List<Dictionary<string, object>>
                            {
                                new Dictionary<string, object>
                                {
                                    ["Id"] = Guid.NewGuid().ToString(),
                                    ["Match"] = true,
                                    // Real BMW TestAutomation.exe SearchAction only handles "therapyplan" and "vehicle"
                                    // (logging "Search type: 'abl' is not handled." for Type="ABL").
                                    ["Type"] = "therapyplan",
                                    ["Pattern"] = ablName.Trim()
                                }
                            }
                        }));
                    }
                    else
                    {
                        buildWarnings.Add(
                            "Installed TestAutomation.exe does not support SearchAction or direct ABL Testmodule execution (e.g. ISTA+ 4.39.20 Standalone); omitted SearchAction — the requested ABL cannot be executed directly via TestAutomation."
                        );
                    }
                    if (!string.IsNullOrEmpty(reportActionName))
                    {
                        vehicleActions.Add(MakeAction(reportActionName, null));
                    }
                    else if (!reportPageMissing)
                    {
                        buildWarnings.Add("Installed TestAutomation.exe supports neither GenerateReportAction nor GenerateVehicleReportAction; omitted report generation action.");
                    }
                    AppendExtraActions(vehicleActions, ablPostExtras, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                case "zip_results":
                    if (string.IsNullOrEmpty(cleanVin))
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["error"] = "vin is required for workflow 'zip_results' (TestAutomation.exe FinalizeTestAction precondition requires VehicleIdentificationByVinAction)."
                        };
                    description = "Archive TestAutomation result directory";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    // Real BMW TestAutomation.exe FinalizeTestAction.IsPreconditionPreserved() requires a preceding vehicle identification action (102/103/104)!
                    vehicleActions.Add(MakeAction("VehicleIdentificationByVinAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin
                    }));
                    // ZipResultAction.IsPreconditionPreserved() requires FinalizeTestAction or GenerateReportAction/GenerateVehicleReportAction before ZipResultAction!
                    vehicleActions.Add(MakeAction("FinalizeTestAction", null));
                    if (!string.IsNullOrEmpty(reportActionName))
                    {
                        vehicleActions.Add(MakeAction(reportActionName, null));
                    }
                    vehicleActions.Add(MakeAction("ZipResultAction", new Dictionary<string, object>
                    {
                        ["DestinationDirectory"] = resolvedResultDir
                    }));
                    AppendExtraActions(vehicleActions, extraActions, resolvedResultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
                    break;

                default:
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = $"Unsupported workflow '{wf}'. Supported: vin_ident_and_test, calculate_test_plan, calculate_measure_plan, execute_abl, vin_lookup_offline, zip_results"
                    };
            }
            }
            catch (ArgumentException ex)
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = ex.Message };
            }

            var simConfig = new Dictionary<string, object>
            {
                ["Name"] = $"BMW-AI-Bridge-{wf}",
                ["Description"] = description,
                ["TestAutomationResult"] = resolvedResultDir,
                ["Configuration"] = null,
                ["MaxParallerOperations"] = 1,
                ["MultipleActionProvider"] = false,
                ["IgnoreRegKeys"] = false,
                ["OnlyCurrentMachineSimulations"] = false,
                // MUST be true for headless invocation: TestAutomation.Program.Main calls Console.ReadKey()
                // when HideStartCommand/HideStopCommand are false, crashing or hanging without a TTY!
                ["HideStartCommand"] = true,
                ["HideStopCommand"] = true,
                ["GlobalActions"] = globalActions,
                ["VehiclesActions"] = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        ["Actions"] = vehicleActions
                    }
                }
            };

            if (string.Equals(
                    Path.GetFullPath(resolvedConfigPath).TrimEnd('\\', '/'),
                    Path.GetFullPath(resolvedResultDir).TrimEnd('\\', '/'),
                    StringComparison.OrdinalIgnoreCase))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"config_path ('{resolvedConfigPath}') and result_dir ('{resolvedResultDir}') cannot point to the same path."
                };
            }
            string parentDir = Path.GetDirectoryName(resolvedConfigPath);
            if (!string.IsNullOrEmpty(parentDir))
                Directory.CreateDirectory(parentDir);
            Directory.CreateDirectory(resolvedResultDir);

            var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            string rawJson = ser.Serialize(simConfig);
            string prettyJson = FormatJson(rawJson);
            File.WriteAllText(resolvedConfigPath, prettyJson, new UTF8Encoding(false));

            var buildOut = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["config_path"] = resolvedConfigPath,
                ["result_dir"] = resolvedResultDir,
                ["workflow"] = wf,
                ["config"] = simConfig
            };
            if (wf == "execute_abl")
            {
                buildOut["supports_search_action"] = supportsSearch;
                buildOut["abl_direct_execution_supported"] = supportsDirectAblExecution;
                buildOut["supported"] = supportsDirectAblExecution;
                if (supportsSearch && !supportsDirectAblExecution)
                {
                    string searchLimitation =
                        "BMW TestAutomation.exe SearchAction only searches generated therapyplan/vehicle XML reports and does NOT directly launch arbitrary ABL Testmodule DLLs. Use ista_abl_session(action='search') or action='inspect_abl' to inspect ABL modules, or ista_abl_session(action='service_procedures') to list supported direct EDIABAS service procedures.";
                    buildOut["limitation"] = searchLimitation;
                    buildWarnings.Add(searchLimitation);
                }
                else if (!supportsSearch && !supportsDirectAblExecution)
                {
                    buildOut["limitation"] =
                        "Installed TestAutomation.exe does not support SearchAction or direct ABL Testmodule execution; the named ABL cannot be executed directly via TestAutomation.";
                }
            }
            if (supportsConfigChange && !string.IsNullOrEmpty(cleanEnetIp) && (iface == "ENET" || iface == "ETHERNET"))
            {
                buildWarnings.Add(
                    "ISTA+ ignores TesterGUI.xVM_VCI_EnetIp at runtime (retained for bridge target-binding audit); ENET target selection relies on OPAPI.UseNetworkVehicleConnections and VIN."
                );
            }
            else if (supportsConfigChange && !string.IsNullOrEmpty(cleanEnetIp) && iface.StartsWith("ICOM", StringComparison.OrdinalIgnoreCase))
            {
                buildWarnings.Add(
                    "ICOM IP was recorded in TesterGUI.xVM_VCI_IcomIp for target-binding audit; ISTA+ runtime ICOM selection also depends on OPAPI network discovery and VIN."
                );
            }
            if (buildWarnings.Count > 0)
                buildOut["warnings"] = buildWarnings;
            return buildOut;
        }

        private static Dictionary<string, object> MakeAction(string name, Dictionary<string, object> parameters)
        {
            return new Dictionary<string, object>
            {
                ["Name"] = name,
                ["Parameters"] = parameters
            };
        }

        private static string ExtraActionName(object rawObj)
        {
            if (rawObj is Dictionary<string, object> d)
                return d.Where(kv => kv.Key.Equals("Name", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                    .Select(kv => kv.Value.ToString().Trim()).FirstOrDefault() ?? "";
            return rawObj == null ? "" : rawObj.ToString().Trim();
        }

        private static bool IsPostFinalizeExtraAction(object rawObj)
        {
            return PostFinalizeActions.Contains(ExtraActionName(rawObj));
        }

        private static bool IsGenerateReportExtraAction(object rawObj)
        {
            return ExtraActionName(rawObj).Equals("GenerateReportAction", StringComparison.OrdinalIgnoreCase);
        }

        private static void SplitExtraActions(List<object> extraActions, out List<object> preFinalize, out List<object> postFinalize)
        {
            preFinalize = new List<object>();
            postFinalize = new List<object>();
            if (extraActions == null || extraActions.Count == 0) return;
            foreach (var rawObj in extraActions)
            {
                if (rawObj == null) continue;
                if (IsPostFinalizeExtraAction(rawObj)) postFinalize.Add(rawObj);
                else preFinalize.Add(rawObj);
            }
        }

        private static void AppendExtraActionsWithFinalize(
            List<Dictionary<string, object>> actions,
            List<object> extraActions,
            string resultDir,
            bool supportsGenerateReport = true,
            bool supportsGenerateVehicleReport = false,
            List<string> buildWarnings = null)
        {
            SplitExtraActions(extraActions, out var pre, out var post);
            AppendExtraActions(actions, pre, resultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
            actions.Add(MakeAction("FinalizeTestAction", null));
            AppendExtraActions(actions, post, resultDir, supportsGenerateReport, supportsGenerateVehicleReport, buildWarnings);
        }

        private static void AppendExtraActions(
            List<Dictionary<string, object>> actions,
            List<object> extraActions,
            string resultDir,
            bool supportsGenerateReport = true,
            bool supportsGenerateVehicleReport = false,
            List<string> buildWarnings = null)
        {
            if (extraActions == null || extraActions.Count == 0) return;
            foreach (var rawObj in extraActions)
            {
                if (rawObj == null) continue;
                if (rawObj is Dictionary<string, object> actionDict)
                {
                    string dictName = "";
                    foreach (var kv in actionDict)
                    {
                        if (kv.Key.Equals("Name", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                        {
                            dictName = kv.Value.ToString().Trim();
                            break;
                        }
                    }
                    if (string.IsNullOrWhiteSpace(dictName))
                        throw new ArgumentException("Each extra_actions object must specify a non-empty 'Name' field.");
                    if (dictName.Equals("GenerateReportAction", StringComparison.OrdinalIgnoreCase) && !supportsGenerateReport && supportsGenerateVehicleReport)
                    {
                        var mapped = new Dictionary<string, object>(actionDict);
                        foreach (var key in mapped.Keys.ToList())
                        {
                            if (key.Equals("Name", StringComparison.OrdinalIgnoreCase))
                                mapped[key] = "GenerateVehicleReportAction";
                        }
                        buildWarnings?.Add("Substituted GenerateReportAction with GenerateVehicleReportAction for installed TestAutomation.exe.");
                        actions.Add(mapped);
                        continue;
                    }
                    if (dictName.Equals("ZipResultAction", StringComparison.OrdinalIgnoreCase))
                    {
                        if (actions.Any(a => a.ContainsKey("Name") && string.Equals(a["Name"]?.ToString(), "ZipResultAction", StringComparison.OrdinalIgnoreCase)))
                            throw new ArgumentException("Duplicate ZipResultAction in extra_actions is not allowed when workflow already includes ZipResultAction (#626).");
                        bool hasDest = false;
                        foreach (var kv in actionDict)
                        {
                            if (kv.Key.Equals("Parameters", StringComparison.OrdinalIgnoreCase) && kv.Value is Dictionary<string, object> pDict)
                            {
                                hasDest = pDict.Any(pkv => pkv.Key.Equals("DestinationDirectory", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(pkv.Value?.ToString()));
                            }
                        }
                        if (!hasDest)
                            throw new ArgumentException("ZipResultAction in extra_actions requires Parameters.DestinationDirectory (#626).");
                    }
                    actions.Add(actionDict);
                    continue;
                }
                string name = rawObj.ToString().Trim();
                if (string.IsNullOrWhiteSpace(name)) continue;
                if (name.Equals("GenerateReportAction", StringComparison.OrdinalIgnoreCase) && !supportsGenerateReport && supportsGenerateVehicleReport)
                {
                    name = "GenerateVehicleReportAction";
                    buildWarnings?.Add("Substituted GenerateReportAction with GenerateVehicleReportAction for installed TestAutomation.exe.");
                }
                if (name.Equals("ZipResultAction", StringComparison.OrdinalIgnoreCase))
                {
                    if (actions.Any(a => a.ContainsKey("Name") && string.Equals(a["Name"]?.ToString(), "ZipResultAction", StringComparison.OrdinalIgnoreCase)))
                        throw new ArgumentException("Duplicate ZipResultAction in extra_actions is not allowed when workflow already includes ZipResultAction (#626).");
                    actions.Add(MakeAction("ZipResultAction", new Dictionary<string, object>
                    {
                        ["DestinationDirectory"] = resultDir
                    }));
                }
                else
                {
                    actions.Add(MakeAction(name, null));
                }
            }
        }

        private static string NormalizeHostOnlyForTaConfig(string rawHost)
        {
            string s = (rawHost ?? "").Trim();
            if (string.IsNullOrEmpty(s)) return "";
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int slashIdx = s.IndexOfAny(new[] { '/', '?', '#' });
            if (slashIdx >= 0) s = s.Substring(0, slashIdx);
            s = s.Trim();
            if (s.IndexOf('@') >= 0) return "";
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int endBr = s.IndexOf(']');
                if (endBr <= 1) return "";
                string rest = s.Substring(endBr + 1);
                if (!string.IsNullOrEmpty(rest))
                {
                    if (!rest.StartsWith(":", StringComparison.Ordinal)) return "";
                    string portPart = rest.Substring(1);
                    if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535)
                        return "";
                }
                s = s.Substring(1, endBr - 1).Trim();
                if (!System.Net.IPAddress.TryParse(s, out var v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
                    return "";
                return s;
            }
            else
            {
                int firstColon = s.IndexOf(':');
                int lastColon = s.LastIndexOf(':');
                if (firstColon == 0) return "";
                if (firstColon > 0 && firstColon == lastColon)
                {
                    string portPart = s.Substring(firstColon + 1);
                    if (int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int p) && p > 0 && p <= 65535)
                        s = s.Substring(0, firstColon).Trim();
                    else
                        return "";
                }
            }
            if (string.IsNullOrEmpty(s)) return "";
            if (System.Net.IPAddress.TryParse(s, out _)) return s;
            if (Regex.IsMatch(s, @"^[A-Za-z0-9._-]{1,128}$")) return s;
            return "";
        }
    }
}

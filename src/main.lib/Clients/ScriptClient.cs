using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients
{
    public record ScriptResult
    {
        public bool Success;
        public string? Output;
    }

    public partial class ScriptClient(ILogService logService, ISettings settings)
    {
        /// <summary>
        /// Replace {Tokens} with values defined in the replacements dictionary
        /// </summary>
        /// <param name="input"></param>
        /// <param name="replacements"></param>
        /// <returns></returns>
        /// Decorator currently broken, might work in a future C# version
        /// [return: NotNullIfNotNull(nameof(input))]
        public static async Task<string> ReplaceTokens(string? input, Dictionary<string, string?> replacements, SecretServiceManager? secretServiceManager = null, bool censor = false)
        {
            // Don't bother with emtpy strings
            if (string.IsNullOrWhiteSpace(input)) 
            {
                return input ?? "";
            }

            // Replace special tokens
            var comparer = StringComparer.OrdinalIgnoreCase;
            var caseInsenstive = new Dictionary<string, string?>(replacements, comparer);
            var ret = new StringBuilder();
            var pos = 0;
            foreach (Match m in TokenRegex().Matches(input))
            {
                // Append part of the string between the current position and the next match
                if (m.Index > pos)
                {
                    ret.Append(input.AsSpan(pos, m.Index - pos));
                    pos = m.Index;
                }

                // Append the replacement value
                var replacement = m.Value;
                var key = m.Value.Trim('{', '}').ToLowerInvariant();
                if (caseInsenstive.TryGetValue(key, out var value))
                {
                    replacement = value;
                }
                else if (key.StartsWith(SecretServiceManager.VaultPrefix))
                {
                    if (secretServiceManager != null && !censor)
                    {
                        replacement = await secretServiceManager.EvaluateSecret(key) ?? replacement;
                    }
                }
                ret.Append(replacement);
                pos += m.Length;
            }

            // Append trailing part of the string after the last match
            if (pos < input.Length)
            {
                ret.Append(input.AsSpan(pos, input.Length - pos));
            }
            return ret.ToString();
        }

        /// <summary>
        /// Start .ps1/.exe/.bat/.sh file
        /// </summary>
        /// <param name="script">Path to the script or program</param>
        /// <param name="parameterTemplate">Parameters with {Tokens}</param>
        /// <param name="replacements">Values of the tokens</param>
        /// <param name="censoredReplacements">Values of the tokens to show in the log instead of the real ones</param>
        /// <param name="secretServiceManager">Resolves {vault://...} tokens</param>
        /// <param name="hideOutput">Leave the output of the script out of the log</param>
        /// <returns></returns>
        public async Task<ScriptResult> RunScript(
            string script,
            string? parameterTemplate,
            Dictionary<string, string?> replacements,
            Dictionary<string, string?>? censoredReplacements = null,
            SecretServiceManager? secretServiceManager = null,
            bool hideOutput = false)
        {
            if (string.IsNullOrWhiteSpace(script))
            {
                logService.Warning("No script configured.");
                return new ScriptResult() { Success = false };
            }
            if (!script.ValidFile(logService))
            {
                return new ScriptResult() { Success = false };
            }

            var template = parameterTemplate ?? "";
            var values = new Dictionary<string, string?>(replacements, StringComparer.OrdinalIgnoreCase);
            if (values.TryGetValue(ScriptParameters.ErrorsToken, out var errors))
            {
                values[ScriptParameters.ErrorsToken] = ScriptParameters.SanitizeErrors(errors);
            }
            if (!string.IsNullOrWhiteSpace(template))
            {
                var displayValues = new Dictionary<string, string?>(values, StringComparer.OrdinalIgnoreCase);
                foreach (var censored in censoredReplacements ?? [])
                {
                    displayValues[censored.Key] = censored.Value;
                }
                var display = await ReplaceTokens(template, displayValues, secretServiceManager, true);
                logService.Information(LogType.All, "Script {script} starting with parameters {parameters}", script, display);
            }
            else
            {
                logService.Information(LogType.All, "Script {script} starting", script);
            }

            // Determine the arguments for the interpreter
            var kind = ScriptParameters.GetKind(script);
            var tokens = await ResolveTokens(template, values, secretServiceManager);
            ProcessStartInfo psi;
            try
            {
                foreach (var token in tokens)
                {
                    if (!ScriptParameters.IsAllowed(kind, token.Value))
                    {
                        throw new ScriptValueException(token);
                    }
                }
                psi = CreatePsi(script, kind, template, tokens);
            }
            catch (ScriptValueException ex)
            {
                var variable = ScriptParameters.EnvironmentName(ex.Token.Name);
                if (variable != null && replacements.Keys.Any(k => string.Equals(k, ex.Token.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    logService.Error("The value of {token} cannot be passed to this script as a parameter. Read it from the environment variable {variable} instead.", ex.Token.Text, variable);
                }
                else
                {
                    logService.Error("The value of {token} cannot be passed to this script as a parameter.", ex.Token.Text);
                }
                return new ScriptResult() { Success = false };
            }
            catch (FormatException ex)
            {
                logService.Error("Unable to process the script parameters: {message}", ex.Message);
                return new ScriptResult() { Success = false };
            }
            catch (InvalidOperationException ex)
            {
                logService.Error("Unable to start the script: {message}", ex.Message);
                return new ScriptResult() { Success = false };
            }
            SetEnvironment(psi, replacements);

            // Start process and monitor output/status
            using var process = new Process { StartInfo = psi };
            var output = new StringBuilder();
            var ret = new StringBuilder();
            process.OutputDataReceived += (s, e) =>
            {
                if (e.Data == null)
                {
                    return;
                }
                ret.AppendLine(e.Data);
                if (!hideOutput)
                {
                    lock (output)
                    {
                        output.AppendLine(e.Data);
                    }
                    logService.Verbose(e.Data);
                }
            };
            process.ErrorDataReceived += (s, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data) && !string.Equals(e.Data, "null"))
                {
                    lock (output)
                    {
                        output.AppendLine($"Error: {e.Data}");
                    }
                    logService.Error("Script error: {0}", e.Data);
                }
            };

            try
            {
                if (!await RunProcess(process))
                {
                    return new ScriptResult { Success = false };
                }
            }
            catch (Exception ex)
            {
                logService.Error(ex, "Unable to run script");
                return new ScriptResult { Success = false };
            }

            // WaitForExitAsync has drained both redirected streams.
            logService.Information(LogType.Event | LogType.Disk | LogType.Notification, output.ToString());
            if (process.ExitCode != 0)
            {
                logService.Error("Script finished with exit code {code}", process.ExitCode);
            }
            else
            {
                logService.Information("Script finished");
            }
            return new ScriptResult
            {
                Success = process.ExitCode == 0,
                Output = ret.ToString()
            };
        }

        private async Task<bool> RunProcess(Process process)
        {
            var timeout = settings.Script.Timeout;
            if (timeout <= 0)
            {
                logService.Error("Script execution timed out before starting. Set Script.Timeout to a positive number of seconds.");
                return false;
            }
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));
            if (!process.Start())
            {
                throw new InvalidOperationException("Process.Start failed");
            }
            logService.Debug("Process launched: {actualScript} (ID: {Id})", process.StartInfo.FileName, process.Id);
            process.BeginErrorReadLine();
            process.BeginOutputReadLine();
            process.StandardInput.Close();
            try
            {
                await process.WaitForExitAsync(deadline.Token);
                deadline.Token.ThrowIfCancellationRequested();
                return true;
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                logService.Error("Script execution timed out after {seconds} seconds", timeout);
                try
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                        await process.WaitForExitAsync(cleanup.Token);
                    }
                }
                catch (Exception ex)
                {
                    logService.Error(ex, "Unable to finish stopping script process {Id}", process.Id);
                }
                return false;
            }
        }

        /// <summary>
        /// Find the tokens in the template that have a value
        /// </summary>
        private static async Task<List<ScriptToken>> ResolveTokens(string template, Dictionary<string, string?> values, SecretServiceManager? secretServiceManager)
        {
            var ret = new List<ScriptToken>();
            if (string.IsNullOrEmpty(template))
            {
                return ret;
            }
            foreach (Match m in TokenRegex().Matches(template))
            {
                var key = m.Value.Trim('{', '}').ToLowerInvariant();
                if (values.TryGetValue(key, out var value))
                {
                    ret.Add(new ScriptToken(m.Index, m.Length, m.Value, key, value ?? ""));
                }
                else if (key.StartsWith(SecretServiceManager.VaultPrefix) && secretServiceManager != null)
                {
                    var secret = await secretServiceManager.EvaluateSecret(key);
                    if (secret != null)
                    {
                        ret.Add(new ScriptToken(m.Index, m.Length, m.Value, key, secret));
                    }
                }
            }
            return ret;
        }

        /// <summary>
        /// Make the value of each token available to the script
        /// as an environment variable
        /// </summary>
        private void SetEnvironment(ProcessStartInfo psi, Dictionary<string, string?> replacements)
        {
            foreach (var replacement in replacements)
            {
                var name = ScriptParameters.EnvironmentName(replacement.Key);
                if (name == null)
                {
                    continue;
                }
                var value = (replacement.Value ?? "").Replace("\0", "");
                if (value.Length > ScriptParameters.MaxEnvironmentValueLength)
                {
                    logService.Warning("The value of {token} is too long for the environment variable {name}", replacement.Key, name);
                    continue;
                }
                psi.Environment[name] = value;
            }
        }

        /// <summary>
        /// Create new ProcessStartInfo object based on provided inputs
        /// </summary>
        /// <param name="script"></param>
        /// <param name="kind"></param>
        /// <param name="template"></param>
        /// <param name="tokens"></param>
        /// <returns></returns>
        private ProcessStartInfo CreatePsi(string script, ScriptKind kind, string template, List<ScriptToken> tokens)
        {
            var actualScript = Environment.ExpandEnvironmentVariables(script);
            var ret = new ProcessStartInfo
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            switch (kind)
            {
                case ScriptKind.PowerShell:
                    var command =
                        "& {\n" +
                        $"& {ScriptParameters.PowerShellLiteral(actualScript)} {ScriptParameters.PowerShellArguments(template, tokens)}\n" +
                        "exit $LASTEXITCODE\n" +
                        "}";
                    ret.FileName = FindPowerShell(settings.Script.PowershellExecutablePath);
                    ret.ArgumentList.Add("-NonInteractive");
                    ret.ArgumentList.Add("-ExecutionPolicy");
                    ret.ArgumentList.Add("Bypass");
                    if (OperatingSystem.IsWindows())
                    {
                        ret.ArgumentList.Add("-WindowStyle");
                        ret.ArgumentList.Add("Hidden");
                    }
                    ret.ArgumentList.Add("-OutputFormat");
                    ret.ArgumentList.Add("Text");
                    // Windows PowerShell 5.1 sends progress and information records to stderr
                    // with -EncodedCommand, even when the output format is Text.
                    ret.ArgumentList.Add("-Command");
                    ret.ArgumentList.Add(command);
                    break;
                case ScriptKind.Shell:
                    ret.FileName = "/bin/sh";
                    ret.ArgumentList.Add(actualScript);
                    foreach (var argument in ScriptParameters.SplitArguments(template, tokens))
                    {
                        ret.ArgumentList.Add(argument);
                    }
                    break;
                case ScriptKind.Batch:
                    ret.FileName = actualScript;
                    ret.Arguments = ScriptParameters.Substitute(template, tokens);
                    break;
                default:
                    ret.FileName = actualScript;
                    foreach (var argument in ScriptParameters.SplitArguments(template, tokens))
                    {
                        ret.ArgumentList.Add(argument);
                    }
                    break;
            }
            return ret;
        }

        /// <summary>
        /// Full path of the PowerShell executable. A name without a folder is
        /// looked up in the system folder or in the PATH, never in the current
        /// folder or the program folder.
        /// </summary>
        /// <param name="setting">Value of Script.PowershellExecutablePath</param>
        /// <exception cref="InvalidOperationException">PowerShell was not found</exception>
        internal static string FindPowerShell(string? setting)
        {
            var name = string.IsNullOrWhiteSpace(setting)
                ? (OperatingSystem.IsWindows() ? "powershell.exe" : "pwsh")
                : setting.Trim();
            if (Path.IsPathFullyQualified(name))
            {
                return name;
            }
            if (name != Path.GetFileName(name))
            {
                throw new InvalidOperationException(
                    $"Script.PowershellExecutablePath has to be a full path or a file name without a folder, not {name}");
            }
            if (OperatingSystem.IsWindows())
            {
                if (!Path.HasExtension(name))
                {
                    name += ".exe";
                }
                if (string.Equals(name, "powershell.exe", StringComparison.OrdinalIgnoreCase))
                {
                    return Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", name);
                }
            }
            return (Environment.GetEnvironmentVariable("PATH") ?? "").
                Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).
                Select(folder => folder.Trim('"')).
                Where(Path.IsPathFullyQualified).
                Select(folder => Path.Combine(folder, name)).
                FirstOrDefault(File.Exists) ??
                throw new InvalidOperationException(
                    $"Unable to find {name}, set Script.PowershellExecutablePath to its full path");
        }

        [GeneratedRegex("{.+?}")]
        private static partial Regex TokenRegex();
    }
}

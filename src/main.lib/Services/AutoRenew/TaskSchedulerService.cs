// Modified by the FastACME project from simple-acme.
using Microsoft.Win32.TaskScheduler;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Extensions;
using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Net = System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    [SupportedOSPlatform("windows")]
    internal class TaskSchedulerService(
        ISettings settings,
        MainArguments arguments,
        IInputService input,
        ILogService log) : IAutoRenewService
    {
        private string TaskName => $"{settings.Client.ClientName.CleanPath()} renew ({settings.BaseUri.CleanUri()})";
        private static string WorkingDirectory => Path.GetDirectoryName(VersionService.ExePath) ?? "";
        private static string ExecutingFile => Path.GetFileName(VersionService.ExePath);

        private bool _installLocationChecked;

        private Task? ExistingTask
        {
            get
            {
                using var taskService = new TaskService();
                return taskService.GetTask(TaskName);
            }
        }

        public bool ConfirmAutoRenew()
        {
            try
            {
                var existingTask = ExistingTask;
                if (existingTask != null)
                {
                    return IsHealthy(existingTask);
                }
                else
                {
                    log.Warning("Scheduled task not configured yet");
                    return false;
                }
            }
            catch (Exception ex)
            {
                log.Error(ex, "Scheduled task health check failed");
                return false;
            }
        }

        private bool IsHealthy(Task task)
        {
            var healthy = true;
            var action = task.Definition.Actions.OfType<ExecAction>().
                Where(action => string.Equals(action.Path?.Trim('"'), VersionService.ExePath, StringComparison.OrdinalIgnoreCase)).
                Where(action => string.Equals(action.WorkingDirectory?.Trim('"'), WorkingDirectory, StringComparison.OrdinalIgnoreCase)).
                FirstOrDefault();
            var trigger = task.Definition.Triggers.FirstOrDefault();
            if (action == null)
            {
                healthy = false;
                log.Warning("Scheduled task points to different location for .exe and/or working directory");
            }
            else
            {
                var filtered = action.Arguments.Replace("--verbose", "").Trim();
                if (!string.Equals(filtered, Arguments, StringComparison.OrdinalIgnoreCase))
                {
                    healthy = false;
                    log.Warning("Scheduled task arguments do not match with expected value");
                }
            }
            if (trigger == null)
            {
                healthy = false;
                log.Warning("Scheduled task doesn't have a trigger configured");
            }
            else
            {
                if (!trigger.Enabled)
                {
                    healthy = false;
                    log.Warning("Scheduled task trigger is disabled");
                }
                if (trigger is DailyTrigger dt)
                {
                    if (dt.StartBoundary.TimeOfDay != settings.ScheduledTask.StartBoundary)
                    {
                        healthy = false;
                        log.Warning("Scheduled task start time mismatch");
                    }
                    if (dt.RandomDelay != settings.ScheduledTask.RandomDelay)
                    {
                        healthy = false;
                        log.Warning("Scheduled task random delay mismatch");
                    }
                }
                else
                {
                    healthy = false;
                    log.Warning("Scheduled task trigger is not daily");
                }
            }
            if (task.Definition.Settings.ExecutionTimeLimit != settings.ScheduledTask.ExecutionTimeLimit)
            {
                healthy = false;
                log.Warning("Scheduled task execution time limit mismatch");
            }
            if (!task.Enabled)
            {
                healthy = false;
                log.Warning("Scheduled task is disabled");
            }

            // Report final result
            if (healthy)
            {
                log.Debug("Scheduled task looks healthy");
                return true;
            }
            else
            {
                log.Warning("Scheduled task exists but does not look healthy");
                return false;
            }
        }

        /// <summary>
        /// Arguments that are supposed to be passed to wacs.exe when the
        /// scheduled task runs
        /// </summary>
        private string Arguments =>
            $"--{nameof(MainArguments.Renew).ToLowerInvariant()} " +
            $"--{nameof(MainArguments.BaseUri).ToLowerInvariant()} " +
            $"\"{settings.BaseUri}\"";

        /// <summary>
        /// Decide to (re)create scheduled task or not
        /// </summary>
        /// <param name="runLevel"></param>
        /// <returns></returns>
        public async Net.Task EnsureAutoRenew(RunLevel runLevel)
        {
            var existingTask = ExistingTask;
            var create = runLevel.HasFlag(RunLevel.ForceTaskScheduler) || existingTask == null;
            if (!create && existingTask != null && !IsHealthy(existingTask))
            {
                if (runLevel.HasFlag(RunLevel.Interactive))
                {
                    create = await input.PromptYesNo($"Do you want to replace the existing task?", false);
                }
                else
                {
                    log.Warning("Proceeding with unhealthy scheduled task, automatic renewals may not work until this is addressed");
                }
            }
            if (create)
            {
                await SetupAutoRenew(runLevel);
            }
            else if (existingTask != null)
            {
                WarnForExistingTask();
            }
        }

        public void CheckInstallLocation()
        {
            if (_installLocationChecked)
            {
                return;
            }
            try
            {
                if (ExistingTask != null)
                {
                    WarnForExistingTask();
                }
            }
            catch (Exception ex)
            {
                log.Debug("Unable to check the scheduled task: {message}", ex.Message);
            }
        }

        private void WarnForExistingTask()
        {
            if (!_installLocationChecked)
            {
                _installLocationChecked = true;
                InstallLocation.WarnForExistingTask(log);
            }
        }

        /// <summary>
        /// (Re)create the scheduled task
        /// </summary>
        /// <param name="runLevel"></param>
        /// <returns></returns>
        public async Net.Task SetupAutoRenew(RunLevel runLevel)
        {
            await InstallLocation.VerifyForSetup(log, settings, input, runLevel);
            using var taskService = new TaskService();
            using var existingTask = taskService.GetTask(TaskName);
            var principal = existingTask?.Definition.Principal;

            log.Information("Registering Task Scheduler entry with the following settings");
            log.Information("- Name {name}", TaskName);
            log.Information("- Path {action}", WorkingDirectory);
            log.Information("- Command {exec} {action}", ExecutingFile, Arguments);
            log.Information("- Start at {start}", settings.ScheduledTask.StartBoundary);
            if (settings.ScheduledTask.RandomDelay.TotalMinutes > 0)
            {
                log.Information("- Random delay {delay}", settings.ScheduledTask.RandomDelay);
            }
            log.Information("- Time limit {limit}", settings.ScheduledTask.ExecutionTimeLimit);

            // Create a new task definition and assign properties
            using var task = taskService.NewTask();
            task.RegistrationInfo.Description = "Check for renewal of ACME certificates.";

            var now = DateTime.Now;
            var runtime = new DateTime(now.Year, now.Month, now.Day,
                settings.ScheduledTask.StartBoundary.Hours,
                settings.ScheduledTask.StartBoundary.Minutes,
                settings.ScheduledTask.StartBoundary.Seconds);

            task.Triggers.Add(new DailyTrigger
            {
                DaysInterval = 1,
                StartBoundary = runtime,
                RandomDelay = settings.ScheduledTask.RandomDelay
            });
            task.Settings.ExecutionTimeLimit = settings.ScheduledTask.ExecutionTimeLimit;
            task.Settings.MultipleInstances = TaskInstancesPolicy.IgnoreNew;
            task.Settings.RunOnlyIfNetworkAvailable = true;
            task.Settings.DisallowStartIfOnBatteries = false;
            task.Settings.StopIfGoingOnBatteries = false;
            task.Settings.StartWhenAvailable = true;

            // Create an action that will launch the app with the renew parameters whenever the trigger fires
            var actionPath = VersionService.ExePath;
            if (actionPath.IndexOf(' ') > -1)
            {
                actionPath = $"\"{actionPath}\"";
            }
            var workingPath = WorkingDirectory;
            _ = task.Actions.Add(new ExecAction(actionPath, Arguments, workingPath));

            task.Principal.RunLevel = TaskRunLevel.Highest;
            var existingUser = principal?.LogonType == TaskLogonType.Group ? principal.GroupId : principal?.UserId;
            await RegisterTask(runLevel, existingUser, principal?.LogonType, (creation, user, password, logonType) =>
            {
                if (logonType == TaskLogonType.Group)
                {
                    task.Principal.GroupId = user;
                }
                else
                {
                    task.Principal.UserId = user;
                }
                task.Principal.LogonType = logonType;
                using var registered = taskService.RootFolder.RegisterTaskDefinition(
                    TaskName, task, creation, user, password, logonType)
                    ?? throw new InvalidOperationException("Windows did not register the scheduled task.");
            });
        }

        // Leave the current task in place until Windows accepts the replacement.
        internal async Net.Task RegisterTask(RunLevel runLevel, string? existingUser, TaskLogonType? existingLogon,
            Action<TaskCreation, string, string?, TaskLogonType> register)
        {
            var interactive = runLevel.HasFlag(RunLevel.Interactive);
            while (true)
            {
                var user = existingLogon == null ? "SYSTEM" : existingUser;
                var logonType = existingLogon ?? TaskLogonType.ServiceAccount;
                if (!arguments.UseDefaultTaskUser && interactive && runLevel.HasFlag(RunLevel.Advanced) &&
                    await input.PromptYesNo("Do you want to specify the user the task will run as?", false))
                {
                    user = await input.RequestString("Enter the username (Domain\\username)");
                    logonType = TaskLogonType.Password;
                }
                if (string.IsNullOrWhiteSpace(user))
                {
                    throw new InvalidOperationException("A scheduled task account is required.");
                }

                string? password = null;
                if (logonType is TaskLogonType.Password or TaskLogonType.InteractiveTokenOrPassword)
                {
                    if (!interactive)
                    {
                        throw new InvalidOperationException("The existing scheduled task requires a password. Update it interactively.");
                    }
                    password = await input.ReadPassword($"Password for {user}");
                    if (string.IsNullOrEmpty(password))
                    {
                        throw new InvalidOperationException("The scheduled task password is required.");
                    }
                }

                try
                {
                    register(TaskCreation.CreateOrUpdate, user, password, logonType);
                    return;
                }
                catch (COMException ex) when (ex.HResult == -2147023570 && password != null)
                {
                    log.Warning("Invalid username/password, please try again");
                }
                catch (UnauthorizedAccessException ex)
                {
                    throw new UnauthorizedAccessException("Unable to register the scheduled task. Run as administrator or equivalent.", ex);
                }
            }
        }
    }
}

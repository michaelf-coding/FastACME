// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;

namespace PKISharp.WACS.Configuration
{
    public class ArgumentsParser(ILogService log, AssemblyService assemblyService, string[] args)
    {
        private int _cacheVersion = -1;
        private IEnumerable<IArgumentsProvider>? _providers;
        private IEnumerable<CommandLineAttribute>? _arguments;
        private IArgumentsProvider? _mainProvider;

        /// <summary>
        /// List of all classes that define command line arguments
        /// </summary>
        internal IEnumerable<IArgumentsProvider> Providers
        {
            get
            {
                if (_providers == null || _cacheVersion != assemblyService.Count)
                {
                    var argumentGroups = assemblyService.GetResolvable<IArguments>();
                    _providers = [.. argumentGroups.Select(x => {
                        var type = typeof(BaseArgumentsProvider<>).MakeGenericType(x.Type);
                        var constr = type.GetConstructor([]) ?? throw new Exception("IArgumentsProvider should have parameterless constructor");
                        try
                        {
                            var ret = (IArgumentsProvider)constr.Invoke([]);
                            ret.Log = log;
                            return ret;
                        }
                        catch (Exception ex)
                        {
                            if (ex.InnerException != null)
                            {
                                ex = ex.InnerException;
                            }
                            log.Error(ex, ex.Message);
                            return null;
                        }
                    }).
                    OfType<IArgumentsProvider>()];

                    _arguments = [.. _providers.SelectMany(x => x.Configuration)];
                    _cacheVersion = assemblyService.Count;
                }
                return _providers;
            }
        }

        /// <summary>
        /// Cached shortcut to main arguments provider
        /// </summary>
        private IArgumentsProvider MainProvider
        {
            get
            {
                _mainProvider ??= Providers.OfType<IArgumentsProvider<MainArguments>>().First();
                return _mainProvider;
            }
        }
 
        public IEnumerable<CommandLineAttribute> Arguments => _arguments ?? [];

        public T? GetArguments<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] T>() where T : class, new()
        {
            foreach (var provider in Providers)
            {
                if (provider is IArgumentsProvider<T> typedProvider)
                {
                    return typedProvider.GetResult(args);
                }
            }
            throw new InvalidOperationException($"Unable to find class that implements IArgumentsProvider<{typeof(T).Name}>");
        }

        /// <summary>
        /// Validate main arguments only
        /// </summary>
        /// <returns></returns>
        internal bool ValidateMain()
        {
            var main = GetArguments<MainArguments>();
            if (main is { Import: true } or { ImportBaseUri: not null })
            {
                log.Error("--import and --importbaseuri are no longer supported. Follow the manual migration steps in DNS-01.md.");
                return false;
            }
            return ValidateProvider(MainProvider, main);
        }

        /// <summary>
        /// General function to validate an argument set
        /// </summary>
        /// <param name="provider"></param>
        /// <param name="main"></param>
        /// <returns></returns>
        private bool ValidateProvider(IArgumentsProvider provider, MainArguments? main)
        {
            var opt = provider.GetResult(args);
            if (opt == null || main == null)
            {
                return false;
            }
            return provider.Validate(opt, main, args);
        }

        /// <summary>
        /// Test if the arguments can be resolved by any of the known providers
        /// </summary>
        /// <returns></returns>
        internal bool Validate()
        {
            var extraOptions = Providers.First().GetExtraArguments(args);
            foreach (var extraOption in extraOptions)
            {
                var super = Arguments.FirstOrDefault(x => string.Equals(x.Name, extraOption, StringComparison.InvariantCultureIgnoreCase));
                if (super == null)
                {
                    log.Error("Unknown argument --{0}, use --help to get a list of possible arguments", extraOption);
                    return false;
                }
            }

            // Validate the others (main provider is checked earlier)
            var others = Providers.Except([MainProvider]);
            var main = GetArguments<MainArguments>();
            foreach (var other in others)
            {
                if (!ValidateProvider(other, main))
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>
        /// Test if any arguments are active, so that we can warn users
        /// that these arguments have no effect on renewals.
        /// </summary>
        /// <returns></returns>
        public bool Active()
        {
            var others = Providers.Except([MainProvider]);
            foreach (var other in others)
            {
                var opt = other.GetResult(args);
                if (opt != null && other.Active(opt, args))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Get list of secret arguments that should be censored in the logs
        /// </summary>
        internal IEnumerable<string> SecretArguments =>
            Providers.SelectMany(provider => provider.Configuration).Where(x => x.Secret).Select(x => x.ArgumentName);

        internal static IEnumerable<string> RedactArguments(IEnumerable<string> arguments, IEnumerable<string> secretNames)
        {
            var names = secretNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
            const string mask = "********";
            var maskNext = false;
            foreach (var argument in arguments)
            {
                var prefix = argument.StartsWith("--", StringComparison.Ordinal) ? 2 :
                    argument.StartsWith('/') || argument.StartsWith('-') ? 1 : 0;
                var delimiter = argument.IndexOfAny(['=', ':']);
                var secret = prefix > 0 && names.Contains(argument[prefix..(delimiter < 0 ? argument.Length : delimiter)]);
                var value = maskNext ? mask : secret && delimiter >= 0 ? argument[..(delimiter + 1)] + mask : argument;
                // A missing value must never expose a following secret option's argument.
                maskNext = secret && delimiter < 0;
                yield return value;
            }
        }

        /// <summary>
        /// Show current command line
        /// </summary>
        internal void ShowCommandLine()
        {
            try
            {
                var censoredArgs = RedactArguments(args, SecretArguments)
                    .Select(arg => arg.Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n"))
                    .Select(arg => arg.Contains(' ') ? $"\"{arg}\"" : arg);
                var argsFormat = args.Length != 0 ? $"Arguments: {string.Join(" ", censoredArgs)}" : "No command line arguments provided";
                log.Verbose(argsFormat);
            }
            catch (Exception ex)
            {
                log.Warning(ex, "Error censoring command line");
            }
        }
    }
}

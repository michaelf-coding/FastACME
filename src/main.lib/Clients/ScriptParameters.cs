using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace PKISharp.WACS.Clients
{
    /// <summary>
    /// Interpreter that runs a script, determined by its extension
    /// </summary>
    public enum ScriptKind
    {
        PowerShell,
        Shell,
        Batch,
        Executable
    }

    /// <summary>
    /// Position of a token in a parameter template and its value
    /// </summary>
    internal record ScriptToken(int Index, int Length, string Text, string Name, string Value);

    /// <summary>
    /// The value of a token cannot be passed to the script as a parameter
    /// </summary>
    internal class ScriptValueException(ScriptToken token) : Exception($"The value of {token.Text} cannot be passed as a script parameter")
    {
        public ScriptToken Token { get; } = token;
    }

    /// <summary>
    /// Builds the arguments of a script from a parameter template and
    /// the values of its tokens. Values are encoded for the interpreter
    /// that runs the script, so that each one arrives as plain text.
    /// </summary>
    internal static partial class ScriptParameters
    {
        public const string EnvironmentPrefix = "FASTACME_";
        public const string ErrorsToken = "Errors";
        public const int MaxErrorsLength = 1000;
        public const int MaxEnvironmentValueLength = 32767;

        private static readonly char[] SingleQuotes = ['\'', '\u2018', '\u2019', '\u201A', '\u201B'];
        private static readonly char[] DoubleQuotes = ['"', '\u201C', '\u201D', '\u201E'];

        public static ScriptKind GetKind(string script)
        {
            if (script.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
            {
                return ScriptKind.PowerShell;
            }
            if (script.EndsWith(".sh", StringComparison.OrdinalIgnoreCase))
            {
                return ScriptKind.Shell;
            }
            if (script.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                script.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase))
            {
                return ScriptKind.Batch;
            }
            return ScriptKind.Executable;
        }

        /// <summary>
        /// Reduce error text to letters, digits, spaces and basic
        /// punctuation, limited to <see cref="MaxErrorsLength"/> characters
        /// </summary>
        public static string SanitizeErrors(string? text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return "";
            }
            if (text.Length > MaxErrorsLength)
            {
                text = text[..MaxErrorsLength];
            }
            var ret = new StringBuilder(text.Length);
            foreach (var c in text)
            {
                ret.Append(char.IsAsciiLetterOrDigit(c) || " .,:;-_/()".Contains(c) ? c : '?');
            }
            return ret.ToString();
        }

        /// <summary>
        /// Name of the environment variable that carries the value
        /// of a token, or null if the token name cannot be used
        /// </summary>
        public static string? EnvironmentName(string token) =>
            EnvironmentNameRegex().IsMatch(token) ? EnvironmentPrefix + token.ToUpperInvariant() : null;

        /// <summary>
        /// Check if a value can be passed to the script as an argument
        /// </summary>
        public static bool IsAllowed(ScriptKind kind, string value)
        {
            if (value.Any(char.IsControl))
            {
                return false;
            }
            if (kind == ScriptKind.Batch)
            {
                return value.All(c => char.IsAsciiLetterOrDigit(c) || " ._-:\\/=,@+*".Contains(c));
            }
            return true;
        }

        /// <summary>
        /// Insert the values in the template as they are. Only used
        /// for batch files, which only receive validated values.
        /// </summary>
        public static string Substitute(string template, IReadOnlyList<ScriptToken> tokens)
        {
            var ret = new StringBuilder();
            var pos = 0;
            foreach (var token in tokens)
            {
                ret.Append(template, pos, token.Index - pos);
                ret.Append(token.Value);
                pos = token.Index + token.Length;
            }
            ret.Append(template, pos, template.Length - pos);
            return ret.ToString();
        }

        /// <summary>
        /// Split the template into separate arguments, following the rules
        /// that .NET and the Microsoft C runtime use: whitespace separates
        /// arguments, double quotes group them and backslashes only escape
        /// a double quote. The value of a token is added to the argument
        /// that the token stands in and never changes how the template is split.
        /// </summary>
        public static List<string> SplitArguments(string template, IReadOnlyList<ScriptToken> tokens)
        {
            var ret = new List<string>();
            var current = new StringBuilder();
            var started = false;
            var inQuotes = false;
            var nextToken = 0;
            var i = 0;
            while (i < template.Length)
            {
                if (nextToken < tokens.Count && tokens[nextToken].Index == i)
                {
                    var token = tokens[nextToken++];
                    current.Append(token.Value);
                    started = true;
                    i += token.Length;
                    continue;
                }
                var c = template[i];
                if (c == '\\')
                {
                    var count = 0;
                    while (i < template.Length && template[i] == '\\')
                    {
                        count++;
                        i++;
                    }
                    if (i < template.Length && template[i] == '"')
                    {
                        current.Append('\\', count / 2);
                        if (count % 2 != 0)
                        {
                            current.Append('"');
                            i++;
                        }
                    }
                    else
                    {
                        current.Append('\\', count);
                    }
                    started = true;
                    continue;
                }
                if (c == '"')
                {
                    if (inQuotes && i + 1 < template.Length && template[i + 1] == '"')
                    {
                        current.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = !inQuotes;
                    }
                    started = true;
                    i++;
                    continue;
                }
                if ((c == ' ' || c == '\t') && !inQuotes)
                {
                    if (started)
                    {
                        ret.Add(current.ToString());
                        current.Clear();
                        started = false;
                    }
                    i++;
                    continue;
                }
                current.Append(c);
                started = true;
                i++;
            }
            if (started)
            {
                ret.Add(current.ToString());
            }
            return ret;
        }

        /// <summary>
        /// Quote a value as a single-quoted PowerShell string
        /// </summary>
        public static string PowerShellLiteral(string value) => $"'{EscapeSingleQuoted(value)}'";

        private static string EscapeSingleQuoted(string value)
        {
            var ret = new StringBuilder(value.Length + 2);
            foreach (var c in value)
            {
                if (SingleQuotes.Contains(c))
                {
                    ret.Append(c);
                }
                ret.Append(c);
            }
            return ret.ToString();
        }

        private static string EscapeDoubleQuoted(string value)
        {
            var ret = new StringBuilder(value.Length + 2);
            foreach (var c in value)
            {
                if (c == '`' || c == '$' || DoubleQuotes.Contains(c))
                {
                    ret.Append('`');
                }
                ret.Append(c);
            }
            return ret.ToString();
        }

        private enum PowerShellContext
        {
            Code,
            SingleQuoted,
            DoubleQuoted,
            SingleHereString,
            DoubleHereString,
            LineComment,
            BlockComment
        }

        private class PowerShellFrame(PowerShellContext context, bool nested, int depth = 0)
        {
            public PowerShellContext Context { get; } = context;
            /// <summary>
            /// Inside a subexpression that is part of a string or a bare word
            /// </summary>
            public bool Nested { get; } = nested;
            /// <summary>
            /// Open parentheses of such a subexpression
            /// </summary>
            public int Depth { get; set; } = depth;
            /// <summary>
            /// Current position is inside a bare word
            /// </summary>
            public bool InWord { get; set; }
        }

        /// <summary>
        /// Insert the values in a PowerShell parameter template. For each token
        /// the template is scanned to find out whether it stands in a single-quoted
        /// string, a double-quoted string or outside of a string, and the value is
        /// encoded for that position. Outside of a string the value becomes a
        /// single-quoted string. Tokens inside comments are left out. Tokens that
        /// are part of a variable name or directly follow an escape character
        /// or a variable name in a double-quoted string are left as they are.
        /// </summary>
        /// <exception cref="FormatException">The template ends inside a string, comment
        /// or subexpression, or a token stands where its value cannot be encoded</exception>
        public static string PowerShellArguments(string template, IReadOnlyList<ScriptToken> tokens)
        {
            var ret = new StringBuilder();
            var stack = new Stack<PowerShellFrame>();
            stack.Push(new PowerShellFrame(PowerShellContext.Code, false));
            var nextToken = 0;
            var inVariable = false;
            var stopParsing = false;
            var wordHasDash = false;
            var i = 0;
            while (i < template.Length)
            {
                var frame = stack.Peek();
                while (nextToken < tokens.Count && tokens[nextToken].Index < i)
                {
                    nextToken++;
                }
                if (nextToken < tokens.Count && tokens[nextToken].Index == i && !inVariable)
                {
                    var token = tokens[nextToken++];
                    if (frame.Nested)
                    {
                        throw new FormatException($"{token.Text} cannot be used in a subexpression that is part of a string or word");
                    }
                    if (stopParsing)
                    {
                        throw new FormatException($"{token.Text} cannot be used after the stop-parsing token");
                    }
                    if ((frame.Context is PowerShellContext.Code or PowerShellContext.SingleQuoted or PowerShellContext.DoubleQuoted) &&
                        IsStopParsingPart(token.Value))
                    {
                        throw new ScriptValueException(token);
                    }
                    switch (frame.Context)
                    {
                        case PowerShellContext.Code:
                            ret.Append(PowerShellLiteral(token.Value));
                            break;
                        case PowerShellContext.SingleQuoted:
                            ret.Append(EscapeSingleQuoted(token.Value));
                            break;
                        case PowerShellContext.DoubleQuoted:
                            ret.Append(EscapeDoubleQuoted(token.Value));
                            break;
                        case PowerShellContext.DoubleHereString:
                            AppendToHereString(ret, EscapeDoubleQuoted(token.Value), DoubleQuotes, token);
                            break;
                        case PowerShellContext.SingleHereString:
                            AppendToHereString(ret, token.Value, SingleQuotes, token);
                            break;
                    }
                    i += token.Length;
                    continue;
                }

                var c = template[i];
                var next = i + 1 < template.Length ? template[i + 1] : '\0';
                inVariable = inVariable && IsVariableCharacter(c);
                if (frame.Context is PowerShellContext.Code or PowerShellContext.SingleQuoted or PowerShellContext.DoubleQuoted)
                {
                    // A word that consists of two dashes and a percent sign
                    // switches PowerShell to passing the rest of the line as is
                    var effective = c == '`' && frame.Context != PowerShellContext.SingleQuoted ? next : c;
                    wordHasDash = wordHasDash || IsDash(effective);
                    stopParsing = stopParsing || (wordHasDash && effective == '%');
                }
                switch (frame.Context)
                {
                    case PowerShellContext.Code:
                        if (c == '`')
                        {
                            if (i + 1 >= template.Length)
                            {
                                throw new FormatException("The parameters end with an escape character");
                            }
                            ret.Append(c).Append(next);
                            frame.InWord = true;
                            i += 2;
                            continue;
                        }
                        if (c == '@' && !frame.InWord && (SingleQuotes.Contains(next) || DoubleQuotes.Contains(next)))
                        {
                            var lineEnd = HereStringStart(template, i + 2);
                            if (lineEnd > 0)
                            {
                                ret.Append(template, i, lineEnd - i);
                                stack.Push(new PowerShellFrame(SingleQuotes.Contains(next) ?
                                    PowerShellContext.SingleHereString :
                                    PowerShellContext.DoubleHereString,
                                    frame.Nested));
                                i = lineEnd;
                                continue;
                            }
                        }
                        if (c == '$' && next == '{')
                        {
                            i = AppendBracedVariable(template, i, ret);
                            frame.InWord = true;
                            continue;
                        }
                        if (c == '$' && next == '(' && (frame.InWord || !IsStatementStart(template, i)))
                        {
                            ret.Append(c).Append(next);
                            stack.Push(new PowerShellFrame(PowerShellContext.Code, true, 1));
                            i += 2;
                            continue;
                        }
                        if (SingleQuotes.Contains(c))
                        {
                            stack.Push(new PowerShellFrame(PowerShellContext.SingleQuoted, frame.Nested));
                        }
                        else if (DoubleQuotes.Contains(c))
                        {
                            stack.Push(new PowerShellFrame(PowerShellContext.DoubleQuoted, frame.Nested));
                        }
                        else if (c == '#' && !frame.InWord)
                        {
                            stack.Push(new PowerShellFrame(PowerShellContext.LineComment, frame.Nested));
                        }
                        else if (c == '<' && next == '#' && !frame.InWord)
                        {
                            stack.Push(new PowerShellFrame(PowerShellContext.BlockComment, frame.Nested));
                            ret.Append(c).Append(next);
                            i += 2;
                            continue;
                        }
                        else if (c == '(' && frame.Depth > 0)
                        {
                            frame.Depth++;
                            frame.InWord = false;
                            wordHasDash = false;
                        }
                        else if (c == ')' && frame.Depth > 0)
                        {
                            frame.Depth--;
                            frame.InWord = false;
                            wordHasDash = false;
                            if (frame.Depth == 0)
                            {
                                stack.Pop();
                            }
                        }
                        else if (char.IsWhiteSpace(c) || "();,|&{}".Contains(c))
                        {
                            frame.InWord = false;
                            wordHasDash = false;
                        }
                        else
                        {
                            frame.InWord = true;
                        }
                        break;
                    case PowerShellContext.SingleQuoted:
                        if (SingleQuotes.Contains(c))
                        {
                            if (SingleQuotes.Contains(next))
                            {
                                ret.Append(c).Append(next);
                                i += 2;
                                continue;
                            }
                            stack.Pop();
                        }
                        break;
                    case PowerShellContext.DoubleQuoted:
                    case PowerShellContext.DoubleHereString:
                        if (c == '`')
                        {
                            if (i + 1 >= template.Length)
                            {
                                throw new FormatException("The parameters end with an escape character");
                            }
                            ret.Append(c).Append(next);
                            i += 2;
                            continue;
                        }
                        if (c == '$' && next == '{')
                        {
                            i = AppendBracedVariable(template, i, ret);
                            continue;
                        }
                        if (c == '$' && next == '(')
                        {
                            ret.Append(c).Append(next);
                            stack.Push(new PowerShellFrame(PowerShellContext.Code, true, 1));
                            i += 2;
                            continue;
                        }
                        if (frame.Context == PowerShellContext.DoubleQuoted && DoubleQuotes.Contains(c))
                        {
                            if (DoubleQuotes.Contains(next))
                            {
                                ret.Append(c).Append(next);
                                i += 2;
                                continue;
                            }
                            stack.Pop();
                        }
                        else if (frame.Context == PowerShellContext.DoubleHereString && IsHereStringEnd(ret, c, DoubleQuotes))
                        {
                            stack.Pop();
                        }
                        else if (c == '$')
                        {
                            inVariable = true;
                        }
                        break;
                    case PowerShellContext.SingleHereString:
                        if (IsHereStringEnd(ret, c, SingleQuotes))
                        {
                            stack.Pop();
                        }
                        break;
                    case PowerShellContext.LineComment:
                        if (c == '\r' || c == '\n')
                        {
                            stack.Pop();
                            stack.Peek().InWord = false;
                        }
                        break;
                    case PowerShellContext.BlockComment:
                        if (c == '#' && next == '>')
                        {
                            ret.Append(c).Append(next);
                            stack.Pop();
                            stack.Peek().InWord = false;
                            i += 2;
                            continue;
                        }
                        break;
                }
                ret.Append(c);
                i++;
            }
            if (stack.Peek().Context == PowerShellContext.LineComment)
            {
                stack.Pop();
            }
            if (stack.Count > 1)
            {
                throw new FormatException("The parameters contain an unterminated string, comment or subexpression");
            }
            return ret.ToString();
        }

        /// <summary>
        /// Characters that continue a variable name after $
        /// </summary>
        private static bool IsVariableCharacter(char c) => char.IsLetterOrDigit(c) || c is '_' or ':' or '?' or '^' or '$';

        private static bool IsDash(char c) => c is '-' or '\u2013' or '\u2014' or '\u2015';

        /// <summary>
        /// Values that could form the stop-parsing token --% together
        /// with the text around them
        /// </summary>
        private static bool IsStopParsingPart(string value) =>
            value.Length > 0 && value.Length <= 3 &&
            "--%".Contains(new string([.. value.Select(c => IsDash(c) ? '-' : c)]));

        /// <summary>
        /// A subexpression only stands on its own after whitespace or
        /// a separator. Elsewhere it may be part of a bare word.
        /// </summary>
        private static bool IsStatementStart(string template, int index) =>
            index == 0 || char.IsWhiteSpace(template[index - 1]) || "(;,|&{".Contains(template[index - 1]);

        /// <summary>
        /// Copy a variable name in the form ${name} as it is
        /// </summary>
        /// <returns>The position after the closing brace</returns>
        private static int AppendBracedVariable(string template, int index, StringBuilder ret)
        {
            var i = index + 2;
            while (i < template.Length && template[i] != '}')
            {
                i += template[i] == '`' ? 2 : 1;
            }
            if (i >= template.Length)
            {
                throw new FormatException("The parameters contain an unterminated variable name");
            }
            ret.Append(template, index, i + 1 - index);
            return i + 1;
        }

        /// <summary>
        /// A here-string starts with @' or @" followed by optional
        /// whitespace and a line break. Returns the position after
        /// the line break, or -1 when this is not a here-string.
        /// </summary>
        private static int HereStringStart(string template, int index)
        {
            while (index < template.Length && (template[index] == ' ' || template[index] == '\t'))
            {
                index++;
            }
            if (index < template.Length && template[index] == '\n')
            {
                return index + 1;
            }
            if (index < template.Length && template[index] == '\r')
            {
                return index + 1 < template.Length && template[index + 1] == '\n' ? index + 2 : index + 1;
            }
            return -1;
        }

        /// <summary>
        /// A here-string ends with a line break followed by the closing
        /// quote and @. Called with each character before it is added.
        /// </summary>
        private static bool IsHereStringEnd(StringBuilder ret, char c, char[] quotes) =>
            c == '@' &&
            ret.Length >= 2 &&
            quotes.Contains(ret[^1]) &&
            (ret[^2] is '\n' or '\r');

        /// <summary>
        /// Add a value to a here-string, unless it would end the here-string
        /// </summary>
        private static void AppendToHereString(StringBuilder ret, string value, char[] quotes, ScriptToken token)
        {
            var start = Math.Max(0, ret.Length - 2);
            var window = ret.ToString(start, ret.Length - start) + value[..Math.Min(2, value.Length)];
            for (var i = 0; i + 2 < window.Length; i++)
            {
                if ((window[i] is '\n' or '\r') && quotes.Contains(window[i + 1]) && window[i + 2] == '@')
                {
                    throw new ScriptValueException(token);
                }
            }
            ret.Append(value);
        }

        [GeneratedRegex("^[A-Za-z0-9_]+$")]
        private static partial Regex EnvironmentNameRegex();
    }
}

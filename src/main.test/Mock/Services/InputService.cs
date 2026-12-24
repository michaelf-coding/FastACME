using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Mock.Services
{
    internal class InputService(List<string> inputs) : IInputService
    {
        private readonly Queue<string> _inputs = new(inputs);
        private string GetNextInput() => _inputs.Dequeue();

        // Enter without any input picks the default choice, as in the console
        private static bool IsChosen(Choice choice, string input) =>
            input == "" ? choice.Default : string.Equals(choice.Command, input, StringComparison.InvariantCultureIgnoreCase);

        public Task<TResult?> ChooseOptional<TSource, TResult>(
            string what,
            IEnumerable<TSource> options,
            Func<TSource, Choice<TResult?>> creator,
            string nullChoiceLabel)
        {
            var input = GetNextInput();
            var choices = options.Select(o => creator(o)).ToList();
            NumberChoices(choices.OfType<Choice>().ToList());
            if (string.Equals(nullChoiceLabel, input))
            {
                return Task.FromResult(default(TResult));
            }
            else
            {
                var x = choices.FirstOrDefault(c => string.Equals(c.Command, input, StringComparison.InvariantCultureIgnoreCase));
                if (x != null)
                {
                    return Task.FromResult(x.Item);
                }
                return Task.FromResult(default(TResult));
            }
        }
        public Task<TResult> ChooseRequired<TSource, TResult>(
            string what,
            IEnumerable<TSource> options,
            Func<TSource, Choice<TResult>> creator)
        {
            var input = GetNextInput();
            var choices = options.Select(creator).ToList();
            NumberChoices(choices.OfType<Choice>().ToList());
            return Task.FromResult(choices.First(c => IsChosen(c, input)).Item);
        }

        public string FormatDate(DateTime date) => "";
        public Task<bool> PromptYesNo(string message, bool defaultOption)
        {
            var input = GetNextInput();
            return Task.FromResult(string.Equals(input, "y", StringComparison.InvariantCultureIgnoreCase));
        }
        public Task<string?> ReadPassword(string what) => Task.FromResult<string?>(GetNextInput());
        public Task<string> RequestString(string what, bool multiline) => Task.FromResult(GetNextInput());
        public Task<int?> RequestInt(string what) => Task.FromResult((int?)int.Parse(GetNextInput()));
        public void Show(string? label, string? value = null, int level = 0) { }
        public Task<bool> Wait(string message = "") => Task.FromResult(true);
        public Task WritePagedList(IEnumerable<Choice> listItems) => Task.CompletedTask;
        public Task<TResult> ChooseFromMenu<TResult>(string what, List<Choice<TResult>> choices, Func<string, Choice<TResult>>? unexpected = null)
        {
            var input = GetNextInput();
            NumberChoices(choices.OfType<Choice>().ToList());
            var choice = choices.FirstOrDefault(c => string.Equals(c.Command, input, StringComparison.InvariantCultureIgnoreCase));
            if (choice == null && unexpected != null)
            {
                choice = unexpected(input);
            }
            if (choice != null)
            {
                return Task.FromResult(choice.Item);
            }
            throw new Exception();
        }
        internal static void NumberChoices(List<Choice> choices)
        {
            foreach (var c in choices)
            {
                c.Command ??= (choices.IndexOf(c) + 1).ToString();
            }
        }

        public void CreateSpace() { }
    }
}

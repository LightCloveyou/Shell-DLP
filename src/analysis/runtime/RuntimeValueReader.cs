using System;
using System.Globalization;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        static object? UnwrapHostValue(object? value)
        {
            // Cmdlet output can carry a built-in PSObject wrapper. Unwrap only
            // the built-in carrier before checking the allowed base types.
            for (int i = 0; i < 3 && value != null &&
                value.GetType().FullName == "System.Management.Automation.PSObject" &&
                value.GetType().Assembly.GetName().Name == "System.Management.Automation"; i++)
            {
                var inner = ReadProperty(value, "ImmediateBaseObject");
                if (ReferenceEquals(inner, value))
                    break;
                value = inner;
            }
            return value;
        }

        static VariableObservation Scalar(object? value, string source)
        {
            value = UnwrapHostValue(value);
            if (value == null)
                return new VariableObservation(true, null, source, "null");
            string? text;
            switch (value)
            {
                case string s:
                    text = s;
                    break;
                case bool b:
                    text = b ? "True" : "False";
                    break;
                case byte _:
                case sbyte _:
                case short _:
                case ushort _:
                case int _:
                case uint _:
                case long _:
                case ulong _:
                case float _:
                case double _:
                case decimal _:
                case char _:
                    text = Convert.ToString(value, CultureInfo.InvariantCulture);
                    break;
                default:
                    int budget = Limits.MaxCollection;
                    var snapshot = Snapshot(value, 0, ref budget);
                    return snapshot == null ? Unknown("unsupported-runtime-type") :
                        new VariableObservation(true, null, source, value.GetType().Name, structured: snapshot);
            }
            return text?.Length > Limits.MaxRuntimeChars ? Unknown("runtime-value-limit") :
                new VariableObservation(true, text, source, value.GetType().Name);
        }

        static VariableObservation ReadRuntimeVariable(object? engineState, string name, bool forceGlobal = false)
        {
            try
            {
                if (!SafeName(name))
                    return Unknown("unsupported-variable-name");
                if (EnvName(name))
                {
                    var v = Environment.GetEnvironmentVariable(BaseName(name));
                    return v == null ? Unknown("environment-not-found") : Scalar(v, "process-environment");
                }
                if (engineState == null)
                    return Unknown("runspace-unavailable");
                var variable = forceGlobal || GlobalName(name)
                    ? InvokeRuntimeMethod(engineState, "GetVariableAtScope", new[] { typeof(string), typeof(string) }, BaseName(name), "global")
                    : InvokeRuntimeMethod(engineState, "GetVariable", new[] { typeof(string) }, name);
                // Never evaluate custom variable getters or stringify arbitrary script objects.
                if (variable == null)
                    return Unknown("variable-not-found");
                if (GetRuntimeTypeName(variable) != "PSVariable")
                    return Unknown("custom-variable");
                return Scalar(ReadProperty(variable, "Value"), "runtime");
            }
            catch { return Unknown("runtime-unavailable"); }
        }

    }
}

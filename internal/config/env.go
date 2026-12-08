package config

import (
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// envPrefix is the documented prefix: environment overrides are
// AEGIS_<SECTION>_<FIELD> in upper snake case (e.g. AEGIS_LIMITS_MAX_INFLIGHT),
// applied after the file and before validation.
const envPrefix = "AEGIS_"

// envProhibited lists the fields an environment variable may not set. They are
// deliberately absent from overrideFields and, per D18, a variable naming one is
// REFUSED rather than ignored: the exposure already happened by the time it is read,
// so silence protects nothing and hides which secret is in force.
var envProhibited = map[string]bool{
	"token_pepper_file": true,
}

// applyEnvOverrides sets every overridable scalar whose variable is present. An
// override that breaks a rule is NOT clamped or ignored: it lands in the Config and
// Validate rejects it, so a bad override fails start-up exactly like a bad file value.
//
// Slice-valued sections (listeners, upstreams, routes, clients) have no
// SECTION_FIELD address and are not overridable; that is a property of the naming
// scheme, not an omission.
func applyEnvOverrides(cfg *Config) error {
	fields := overrideFields(cfg)

	// Iterate the environment, not the schema: a variable naming a field the schema
	// does not have must be an error, and iterating the schema would silently drop it
	// (the fail-silent class D17(c) exists to close).
	for _, entry := range os.Environ() {
		name, raw, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(name, envPrefix) {
			continue
		}
		if name == EnvName("auth", "token_pepper_file") {
			// D18: refused, never ignored. Silently dropping it would leave the
			// process serving with the file's pepper while the operator believes the
			// environment's is in use — every token hashed with a secret nobody
			// intended, and the deployment looking healthy.
			return newErr(name, "***", "is not overridable; supply the pepper in the config file (mode 0600)")
		}
		field, known := fields[name]
		if !known {
			return newErr(name, strconv.Quote(raw), "names no overridable field in the schema")
		}
		if err := setFromString(field, raw, name); err != nil {
			return err
		}
	}
	return nil
}

// overrideFields maps every overridable environment variable to the field it sets,
// derived from the json tags so the table cannot drift from the struct.
func overrideFields(cfg *Config) map[string]reflect.Value {
	out := make(map[string]reflect.Value)
	root := reflect.ValueOf(cfg).Elem()
	t := root.Type()
	for i := 0; i < t.NumField(); i++ {
		section := t.Field(i)
		sectionTag := strings.Split(section.Tag.Get("json"), ",")[0]
		if sectionTag == "" || sectionTag == "-" || section.Type.Kind() != reflect.Struct {
			continue // a slice section has no SECTION_FIELD address
		}
		val := root.Field(i)
		st := section.Type
		for j := 0; j < st.NumField(); j++ {
			fieldTag := strings.Split(st.Field(j).Tag.Get("json"), ",")[0]
			if fieldTag == "" || fieldTag == "-" || envProhibited[fieldTag] {
				continue
			}
			out[EnvName(sectionTag, fieldTag)] = val.Field(j)
		}
	}
	return out
}

// setFromString converts an environment string to the field's type. A conversion
// failure is a typed error whose Field is THE VARIABLE NAME: the operator needs to
// know what to unset, not which Go struct field it maps to.
func setFromString(field reflect.Value, raw, name string) error {
	if field.Type() == reflect.TypeOf(time.Duration(0)) {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return newErr(name, strconv.Quote(raw), "is not a Go duration string")
		}
		field.Set(reflect.ValueOf(d))
		return nil
	}
	switch field.Kind() {
	case reflect.String:
		field.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return newErr(name, strconv.Quote(raw), "is not a boolean")
		}
		field.SetBool(b)
	case reflect.Int:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return newErr(name, strconv.Quote(raw), "is not an integer")
		}
		field.SetInt(int64(n))
	case reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return newErr(name, strconv.Quote(raw), "is not an integer")
		}
		field.SetInt(n)
	case reflect.Uint16:
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil {
			return newErr(name, strconv.Quote(raw), "is not a 16-bit unsigned integer")
		}
		field.SetUint(n)
	default:
		return newErr(name, strconv.Quote(raw), "has no override handler")
	}
	return nil
}

// EnvName reports the override variable for a section/field pair, so a test or a
// deployment check does not re-derive the naming scheme by hand.
func EnvName(section, field string) string {
	return envPrefix + strings.ToUpper(section) + "_" + strings.ToUpper(field)
}

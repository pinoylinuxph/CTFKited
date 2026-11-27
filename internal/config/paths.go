// Package config resolves and validates CTFKited configuration without side effects.
package config

import (
	"fmt"
	"os"
	"path/filepath"
)

const maxConfigBytes int64 = 1 << 20

// Environment contains the only environment-derived values accepted by the
// configuration boundary. Callers capture it once before calling Load.
type Environment struct {
	HomeDir    string
	ConfigHome string
	DataHome   string
	CacheHome  string
}

// Locations contains the resolved XDG paths used by later application layers.
type Locations struct {
	ConfigFile string
	DataDir    string
	CacheDir   string
}

// EnvironmentFromOS captures the documented XDG environment inputs once.
func EnvironmentFromOS() (Environment, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return Environment{}, fmt.Errorf("resolve home directory: %w", err)
	}

	return Environment{
		HomeDir:    homeDir,
		ConfigHome: os.Getenv("XDG_CONFIG_HOME"),
		DataHome:   os.Getenv("XDG_DATA_HOME"),
		CacheHome:  os.Getenv("XDG_CACHE_HOME"),
	}, nil
}

// ResolveLocations derives the documented XDG locations without creating them.
func ResolveLocations(environment Environment) (Locations, error) {
	homeDir, err := absolutePath(environment.HomeDir, "home directory")
	if err != nil {
		return Locations{}, err
	}

	configHome, err := xdgRoot(environment.ConfigHome, filepath.Join(homeDir, ".config"), "XDG_CONFIG_HOME")
	if err != nil {
		return Locations{}, err
	}
	dataHome, err := xdgRoot(environment.DataHome, filepath.Join(homeDir, ".local", "share"), "XDG_DATA_HOME")
	if err != nil {
		return Locations{}, err
	}
	cacheHome, err := xdgRoot(environment.CacheHome, filepath.Join(homeDir, ".cache"), "XDG_CACHE_HOME")
	if err != nil {
		return Locations{}, err
	}

	return Locations{
		ConfigFile: filepath.Join(configHome, executableName, "config.toml"),
		DataDir:    filepath.Join(dataHome, executableName),
		CacheDir:   filepath.Join(cacheHome, executableName),
	}, nil
}

func xdgRoot(value, fallback, variable string) (string, error) {
	if value == "" {
		return fallback, nil
	}
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s must be an absolute path", variable)
	}

	return filepath.Clean(value), nil
}

func absolutePath(value, name string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%s is empty", name)
	}
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s must be an absolute path", name)
	}

	return filepath.Clean(value), nil
}

func readConfigFile(path string, required bool) ([]byte, bool, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, false, fmt.Errorf("resolve configuration path: %w", err)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat configuration file %q: %w", absPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("configuration path %q is not a regular file", absPath)
	}
	if info.Size() > maxConfigBytes {
		return nil, false, fmt.Errorf("configuration file %q exceeds %d bytes", absPath, maxConfigBytes)
	}

	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return nil, false, fmt.Errorf("resolve configuration file %q: %w", absPath, err)
	}
	resolvedInfo, err := os.Stat(resolvedPath)
	if err != nil {
		return nil, false, fmt.Errorf("stat resolved configuration file %q: %w", resolvedPath, err)
	}
	if !resolvedInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("resolved configuration path %q is not a regular file", resolvedPath)
	}

	contents, err := os.ReadFile(resolvedPath)
	if err != nil {
		return nil, false, fmt.Errorf("read configuration file %q: %w", resolvedPath, err)
	}
	if int64(len(contents)) > maxConfigBytes {
		return nil, false, fmt.Errorf("configuration file %q exceeds %d bytes", resolvedPath, maxConfigBytes)
	}

	return contents, true, nil
}

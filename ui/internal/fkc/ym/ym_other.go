//go:build !windows && !darwin

package ym

import "errors"

// Десктопная Яндекс Музыка есть только для Windows и macOS. Заглушки держат
// пакет собираемым (и тесты ядра запускаемыми) на прочих ОС.

var errUnsupported = errors.New("яндекс музыка для этой системы не выпускается")

func ExePath(dir string) string       { return dir }
func ASARPath(dir string) string      { return dir + "/resources/app.asar" }
func IntegrityPath(dir string) string { return ExePath(dir) }
func AfterPatch(string) error         { return nil }
func Explain(err error) error         { return err }
func Valid(string) bool               { return false }
func FindDir() (string, error)        { return "", errUnsupported }
func IsRunning() bool                 { return false }
func Kill()                           {}
func Launch(string) error             { return errUnsupported }

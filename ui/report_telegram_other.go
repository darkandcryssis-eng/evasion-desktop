//go:build !windows

package main

func protectReportLink(data []byte) ([]byte, error)   { return data, nil }
func unprotectReportLink(data []byte) ([]byte, error) { return data, nil }

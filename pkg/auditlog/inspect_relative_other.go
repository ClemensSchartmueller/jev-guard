//go:build !unix

package auditlog

func rotationInspectionError(_ string, err error) error { return err }

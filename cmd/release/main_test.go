package main

import "testing"

func TestOfficialReleaseRejectsMissingEndpoint(t *testing.T) {
	if err := verifyReportURL("niubwaf", []byte("ordinary local build")); err == nil {
		t.Fatal("a build without the official endpoint passed release verification")
	}
	if err := verifyReportURL("niubwaf", []byte(officialReportURL)); err == nil {
		t.Fatal("the source build's fallback URL passed official release verification")
	}
	if err := verifyReportURL("niubwaf.exe", []byte(officialReportLinkValue+"-wrong\x00")); err == nil {
		t.Fatal("a prefix of the configured URL passed official release verification")
	}
	if err := verifyReportURL("niubwaf.exe", []byte(officialReportLinkValue+"\x00")); err != nil {
		t.Fatal(err)
	}
}

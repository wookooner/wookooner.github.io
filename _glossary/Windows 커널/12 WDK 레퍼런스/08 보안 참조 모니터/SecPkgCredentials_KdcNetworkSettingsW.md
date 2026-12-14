---
title: "SecPkgCredentials_KdcNetworkSettingsW"
ko: "KDC 네트워크 설정 자격 증명"
kind: struct
summary: "SecPkgCredentials_KdcNetworkSettingsW 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-secpkgcredentials_kdcnetworksettingsw"
---

## 공식 설명

> Learn more about the SecPkgCredentials_KdcNetworkSettingsW structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 11, version 24H2 |

## 필드

- [[SecPkgCredentials_KdcNetworkSettingsW.Version|Version]] — 네트워크 설정 버전
- [[SecPkgCredentials_KdcNetworkSettingsW.Flags|Flags]] — 네트워크 설정 플래그
- [[SecPkgCredentials_KdcNetworkSettingsW.ProxyServerOffset|ProxyServerOffset]] — 프록시 서버 오프셋
- [[SecPkgCredentials_KdcNetworkSettingsW.ProxyServerLength|ProxyServerLength]] — 프록시 서버 길이
- [[SecPkgCredentials_KdcNetworkSettingsW.ClientTlsCredOffset|ClientTlsCredOffset]] — 클라이언트 TLS 자격 증명 오프셋
- [[SecPkgCredentials_KdcNetworkSettingsW.ClientTlsCredLength|ClientTlsCredLength]] — 클라이언트 TLS 자격 증명 길이
- [[SecPkgCredentials_KdcNetworkSettingsW.DcDiscoveryFlags|DcDiscoveryFlags]] — DC 검색 플래그

## 출처

- Microsoft Learn: [SecPkgCredentials_KdcNetworkSettingsW](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-secpkgcredentials_kdcnetworksettingsw)

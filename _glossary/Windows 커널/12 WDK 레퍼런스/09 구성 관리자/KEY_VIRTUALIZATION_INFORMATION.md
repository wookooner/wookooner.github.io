---
title: "KEY_VIRTUALIZATION_INFORMATION"
ko: "키 가상화 정보"
kind: struct
summary: "KEY_VIRTUALIZATION_INFORMATION 구조체는 레지스트리 키 또는 하위 키에 대해 사용 가능한 기본 정보를 정의한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_key_virtualization_information"
---

## 공식 설명

> The KEY_VIRTUALIZATION_INFORMATION structure defines the basic information that is available for a registry key or subkey.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Available on Windows Vista and later versions of the Windows operating system. |

## 필드

- [[KEY_VIRTUALIZATION_INFORMATION.VirtualizationCandidate|VirtualizationCandidate]] — 가상화 후보 여부
- [[KEY_VIRTUALIZATION_INFORMATION.VirtualizationEnabled|VirtualizationEnabled]] — 가상화 사용 여부
- [[KEY_VIRTUALIZATION_INFORMATION.VirtualTarget|VirtualTarget]] — 가상 키 여부
- [[KEY_VIRTUALIZATION_INFORMATION.VirtualStore|VirtualStore]] — 가상 저장소 경로 여부
- [[KEY_VIRTUALIZATION_INFORMATION.VirtualSource|VirtualSource]] — 가상화 이력 여부
- [[KEY_VIRTUALIZATION_INFORMATION.Reserved|Reserved]] — 시스템 예약

## 출처

- Microsoft Learn: [KEY_VIRTUALIZATION_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_key_virtualization_information)

---
title: "IoGetConfigurationInformation"
ko: "I/O 구성 정보 조회"
kind: function
summary: "IoGetConfigurationInformation 함수(ntddk.h)는 I/O 관리자의 전역 구성 정보 구조체에 대한 포인터를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetconfigurationinformation"
---

## 공식 설명

> The IoGetConfigurationInformation function (ntddk.h) returns a pointer to the I/O manager's global configuration information structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

IoGetConfigurationInformation returns a pointer to a CONFIGURATION_INFORMATION structure.

## 출처

- Microsoft Learn: [IoGetConfigurationInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetconfigurationinformation)

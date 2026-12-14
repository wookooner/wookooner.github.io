---
title: "IoSetShadowFileInformation"
ko: "섀도 파일 정보 설정"
kind: function
summary: "이 항목은 IoSetShadowFileInformation 함수를 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[FILE_OBJECT]]", "[[PVOID]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetshadowfileinformation"
---

## 공식 설명

> This topic describes the IoSetShadowFileInformation function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Defines the PFILE_OBJECT parameter *FileObject*. | [[FILE_OBJECT]] |
| `BackingFileObject` | in | Defines the PFILE_OBJECT parameter *BackingFileObject*. | [[FILE_OBJECT]] |
| `BackingFltInstance` | in | Defines the PVOID parameter *BackingFltInstance*. | [[PVOID]] |

## 반환값

NTSTATUS

## 출처

- Microsoft Learn: [IoSetShadowFileInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetshadowfileinformation)

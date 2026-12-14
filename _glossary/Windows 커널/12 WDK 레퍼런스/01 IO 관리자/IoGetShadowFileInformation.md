---
title: "IoGetShadowFileInformation"
ko: "섀도 파일 정보 조회"
kind: function
summary: "이 항목은 IoGetShadowFileInformation 함수를 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetshadowfileinformation"
---

## 공식 설명

> This topic describes the IoGetShadowFileInformation function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Defines the PFILE_OBJECT parameter FileObject. | [[FILE_OBJECT]] |

## 반환값

Returns a pointer to a IO_FOEXT_SHADOW_FILE structure.

## 출처

- Microsoft Learn: [IoGetShadowFileInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetshadowfileinformation)

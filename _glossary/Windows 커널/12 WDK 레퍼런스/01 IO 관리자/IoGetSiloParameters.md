---
title: "IoGetSiloParameters"
ko: "파일의 컨테이너 포함 여부"
kind: function
summary: "이 루틴은 파일이 컨테이너 컨텍스트 내에 있는지 여부를 나타낸다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetsiloparameters"
---

## 공식 설명

> This routine indicates if a file is within a Container context.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | The file in question. |  |

## 반환값

If null, the file is not in a container context.

## 출처

- Microsoft Learn: [IoGetSiloParameters](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetsiloparameters)

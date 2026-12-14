---
title: "KBUGCHECK_DUMP_IO"
ko: "크래시 덤프 I/O 작업"
kind: struct
summary: "KBUGCHECK_DUMP_IO 구조체는 크래시 덤프 파일에 대한 I/O 작업을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_dump_io"
---

## 공식 설명

> The KBUGCHECK_DUMP_IO structure describes an I/O operation on the crash dump file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP with Service Pack 1 (SP1), Windows Server 2003, and later versions of the Windows operating system. |

## 필드

- [[KBUGCHECK_DUMP_IO.Offset|Offset]] — 덤프 파일 오프셋
- [[KBUGCHECK_DUMP_IO.Buffer|Buffer]] — 기록할 데이터 버퍼
- [[KBUGCHECK_DUMP_IO.BufferLength|BufferLength]] — 버퍼 길이
- [[KBUGCHECK_DUMP_IO.Type|Type]] — 덤프 데이터 유형

## 출처

- Microsoft Learn: [KBUGCHECK_DUMP_IO](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_dump_io)

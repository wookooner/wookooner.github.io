---
title: "KBUGCHECK_SECONDARY_DUMP_DATA"
ko: "보조 덤프 데이터"
kind: struct
summary: "KBUGCHECK_SECONDARY_DUMP_DATA 구조체는 KbCallbackSecondaryDumpData 루틴이 크래시 덤프 파일에 쓸 드라이버 제공 데이터 섹션을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_secondary_dump_data"
---

## 공식 설명

> The KBUGCHECK_SECONDARY_DUMP_DATA structure describes a section of driver-supplied data to be written by KbCallbackSecondaryDumpData routine to the crash dump file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP with Service Pack 1 (SP1), Windows Server 2003, and later versions of the Windows operating system. |

## 필드

- [[KBUGCHECK_SECONDARY_DUMP_DATA.InBuffer|InBuffer]] — 시스템 할당 입력 버퍼
- [[KBUGCHECK_SECONDARY_DUMP_DATA.InBufferLength|InBufferLength]] — 입력 버퍼 크기
- [[KBUGCHECK_SECONDARY_DUMP_DATA.MaximumAllowed|MaximumAllowed]] — 최대 기록 허용량
- [[KBUGCHECK_SECONDARY_DUMP_DATA.Guid|Guid]] — 덤프 데이터 GUID
- [[KBUGCHECK_SECONDARY_DUMP_DATA.OutBuffer|OutBuffer]] — 출력 버퍼
- [[KBUGCHECK_SECONDARY_DUMP_DATA.OutBufferLength|OutBufferLength]] — 출력 버퍼 크기

## 출처

- Microsoft Learn: [KBUGCHECK_SECONDARY_DUMP_DATA](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_secondary_dump_data)

---
title: "SeDeleteObjectAuditAlarm"
ko: "객체 삭제 감사/경보 생성"
kind: function
summary: "SeDeleteObjectAuditAlarm 루틴은 삭제 표시된 객체에 대한 감사 및 경보 메시지를 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sedeleteobjectauditalarm"
---

## 공식 설명

> The SeDeleteObjectAuditAlarm routine generates audit and alarm messages for an object that is marked for deletion.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Address of the object. |  |
| `Handle` | in | A unique 32-bit value representing the client's handle to the object. |  |

## 출처

- Microsoft Learn: [SeDeleteObjectAuditAlarm](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sedeleteobjectauditalarm)

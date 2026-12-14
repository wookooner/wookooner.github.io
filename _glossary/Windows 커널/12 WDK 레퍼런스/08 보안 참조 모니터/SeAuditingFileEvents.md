---
title: "SeAuditingFileEvents"
ko: "파일 열기 감사 여부 확인"
kind: function
summary: "SeAuditingFileEvents 루틴은 파일 열기 이벤트가 현재 감사되고 있는지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditingfileevents"
---

## 공식 설명

> The SeAuditingFileEvents routine determines whether file open events are currently being audited.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessGranted` | in | Set to TRUE if the access attempt was successful, FALSE otherwise. |  |
| `SecurityDescriptor` | in | This parameter is ignored. |  |

## 반환값

SeAuditingFileEvents returns TRUE if file open events are currently being audited, FALSE otherwise.

## 출처

- Microsoft Learn: [SeAuditingFileEvents](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditingfileevents)

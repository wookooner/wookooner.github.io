---
title: "SeAuditingFileOrGlobalEvents"
ko: "파일/전역 이벤트 감사 여부"
kind: function
summary: "SeAuditingFileOrGlobalEvents 루틴은 파일 또는 전역 이벤트가 현재 감사되고 있는지 판별한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[보안 설명자]]", "[[SeAuditingFileEvents]]", "[[SeDeleteObjectAuditAlarm]]", "[[SeOpenObjectAuditAlarm]]", "[[SeOpenObjectForDeleteAuditAlarm]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditingfileorglobalevents"
---

## 공식 설명

> The SeAuditingFileOrGlobalEvents routine determines whether file or global events are currently being audited.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessGranted` | in | Set to TRUE if the access attempt was successful, FALSE otherwise. |  |
| `SecurityDescriptor` | in | Pointer to the security descriptor protecting the object being accessed. |  |
| `SubjectSecurityContext` | in | Pointer to the subject's captured security context. |  |

## 반환값

SeAuditingFileOrGlobalEvents returns TRUE if file or global events are currently being audited, FALSE otherwise.

## 출처

- Microsoft Learn: [SeAuditingFileOrGlobalEvents](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seauditingfileorglobalevents)

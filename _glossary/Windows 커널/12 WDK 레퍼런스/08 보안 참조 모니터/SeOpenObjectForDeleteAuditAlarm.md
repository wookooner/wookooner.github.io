---
title: "SeOpenObjectForDeleteAuditAlarm"
ko: "삭제용 열기 감사/경보 생성"
kind: function
summary: "SeOpenObjectForDeleteAuditAlarm 루틴은 객체를 삭제하기 위해 열려는 시도가 있을 때 감사 및 경보 메시지를 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seopenobjectfordeleteauditalarm"
---

## 공식 설명

> The SeOpenObjectForDeleteAuditAlarm routine generates audit and alarm messages when an attempt is made to open an object for deletion.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ObjectTypeName` | in | Pointer to a null-terminated string specifying the type of object to which the client is requesting access. |  |
| `Object` | in, optional | Address of the object being opened with intent to delete. |  |
| `AbsoluteObjectName` | in, optional | Pointer to a null-terminated string specifying the name of the object being opened with intent to delete. |  |
| `SecurityDescriptor` | in | A pointer to the security descriptor structure for the object being opened with intent to delete. |  |
| `AccessState` | in | Pointer to an access state structure containing the object's subject context, remaining desired access types, granted access types, and, optionally, a privilege set to indicate which privileges were used to permit the… |  |
| `ObjectCreated` | in | Set to TRUE if the open operation causes a new object to be created, or FALSE if an existing object is opened. |  |
| `AccessGranted` | in | Set to TRUE if open access was granted based on a previous access check or privilege check, or FALSE if it was denied. |  |
| `AccessMode` | in | Access mode used for the access check. |  |
| `GenerateOnClose` | out | Pointer to a flag set by the audit generation routine when SeOpenObjectAuditAlarm returns. |  |

## 출처

- Microsoft Learn: [SeOpenObjectForDeleteAuditAlarm](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seopenobjectfordeleteauditalarm)

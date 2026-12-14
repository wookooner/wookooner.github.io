---
title: "SeCreateClientSecurityFromSubjectContext"
ko: "주체 컨텍스트로 클라이언트 보안 생성"
kind: function
summary: "SeCreateClientSecurityFromSubjectContext 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SeImpersonateClientEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurityfromsubjectcontext"
---

## 공식 설명

> Learn more about the SeCreateClientSecurityFromSubjectContext routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubjectContext` | in | Pointer to the security subject context of the client to be impersonated. |  |
| `ClientSecurityQos` | in | Pointer to a caller-allocated SECURITY_QUALITY_OF_SERVICE structure indicating what form of impersonation is to be performed. |  |
| `ServerIsRemote` | in | Set to TRUE if the server of the client's request is remote. |  |
| `ClientContext` | out | Pointer to a caller-allocated SECURITY_CLIENT_CONTEXT structure to be initialized. |  |

## 반환값

SeCreateClientSecurityFromSubjectContext returns STATUS_SUCCESS when it successfully initializes the security client context.

## 출처

- Microsoft Learn: [SeCreateClientSecurityFromSubjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurityfromsubjectcontext)

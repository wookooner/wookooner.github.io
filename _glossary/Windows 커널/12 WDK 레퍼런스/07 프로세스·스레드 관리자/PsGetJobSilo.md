---
title: "PsGetJobSilo"
ko: "작업의 Silo 조회"
kind: function
summary: "이 루틴은 계층에서 Silo인 첫 번째 작업을 반환하며, 반환된 포인터는 제공된 Job 객체가 참조되는 동안 유효하다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobsilo"
---

## 공식 설명

> This routine returns the first job in the hierarchy that is a Silo. The returned pointer is valid as long as the supplied Job object remains referenced.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Job` | in | A job object. |  |
| `Silo` | out | A pointer that receives the silo for the job. |  |

## 반환값

The following NT status codes are returned: | Return code | Description | |---|---| | STATUS_INVALID_PARAMETER | The *Job* parameter is NULL. | | STATUS_JOB_NO_CONTAINER | No silo is present. | | STATUS_SUCCESS | A PESILO is returned successfully. |

## 출처

- Microsoft Learn: [PsGetJobSilo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobsilo)

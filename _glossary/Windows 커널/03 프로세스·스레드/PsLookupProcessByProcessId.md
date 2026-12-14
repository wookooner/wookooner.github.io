---
title: "PsLookupProcessByProcessId"
ko: "PID로 프로세스 찾기"
kind: function
aliases: ["PspCidTable"]
summary: "PID로 프로세스의 _EPROCESS 포인터를 얻는 함수. 참조 카운트가 하나 올라가므로 다 쓰면 내려야 한다."
defined_in: "ntoskrnl.exe · 익스포트 (ntifs.h)"
related: ["[[EPROCESS]]", "[[ObDereferenceObject]]", "[[Reference count]]"]
status: draft
---

## 어떻게 쓰이나

- `NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);`
- 성공하면 객체 [[Reference count|참조]]가 +1 된다. 사용 후 [[ObDereferenceObject]]를 꼭 부른다.
- 내부적으로 PID → 객체 표(`PspCidTable`)를 찾는다.

## 헷갈리는 점

- `ObDereferenceObject`를 빠뜨리면 프로세스 객체가 영원히 해제되지 않는다(누수). 반대로 두 번 부르면 [[Use-after-free]] 위험.
- PID는 재사용된다. 오래 들고 있던 PID로 찾으면 다른 프로세스일 수 있다.
- 스레드용 짝: `PsLookupThreadByThreadId`.

## 공식 레퍼런스 (Microsoft Learn)

> The PsLookupProcessByProcessId routine accepts the process ID of a process and returns a referenced pointer to EPROCESS structure of the process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessId` | in | Specifies the process ID of the process. |  |
| `Process` | out | Returns a referenced pointer to the EPROCESS structure of process specified by ProcessId. |  |

### 반환값

PsLookupProcessByProcessId returns STATUS_SUCCESS on success or an appropriate NTSTATUS value, such as: Return code Description STATUS_INVALID_PARAMETER Specifies in Windows XP and earlier versions of Windows the process ID was not found.

### 출처

- Microsoft Learn: [PsLookupProcessByProcessId](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupprocessbyprocessid)

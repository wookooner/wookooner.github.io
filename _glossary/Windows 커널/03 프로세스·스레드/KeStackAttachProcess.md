---
title: "KeStackAttachProcess"
ko: "다른 프로세스 주소 공간에 붙기"
kind: function
aliases: ["KAPC_STATE"]
summary: "현재 스레드를 잠시 다른 프로세스의 주소 공간에 붙이는 함수. 그 프로세스의 사용자 메모리를 읽고 쓸 때 쓴다."
defined_in: "ntoskrnl.exe · 익스포트 (ntifs.h)"
related: ["[[CR3]]", "[[PsGetCurrentProcess]]", "[[Virtual memory]]"]
status: draft
---

## 어떻게 쓰이나

- `KeStackAttachProcess(PEPROCESS Process, PKAPC_STATE ApcState);` … 작업 … `KeUnstackDetachProcess(ApcState);`
- 붙는 동안 [[CR3]]가 대상 프로세스 것으로 바뀌어 그 프로세스의 사용자 주소가 보인다.

## 헷갈리는 점

- attach 중 [[PsGetCurrentProcess]]는 대상 프로세스를 돌려준다.
- 반드시 detach 해야 한다. 짝이 안 맞으면 [[Bug check]].
- 옛 API `KeAttachProcess`는 쓰지 않는다.

## 공식 레퍼런스 (Microsoft Learn)

> The KeStackAttachProcess routine attaches the current thread to the address space of the target process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PROCESS` |  |  |  |
| `ApcState` | out | An opaque pointer to a KAPC_STATE structure. |  |

### 출처

- Microsoft Learn: [KeStackAttachProcess](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess)

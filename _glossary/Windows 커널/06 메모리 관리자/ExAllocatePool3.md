---
title: "ExAllocatePool3"
ko: "확장 매개변수 기반 풀 할당"
kind: "function"
aliases: []
summary: "플래그·크기·태그에 추가 매개변수를 결합해 커널 풀 메모리를 할당한다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

플래그·크기·태그에 추가 매개변수를 결합해 커널 풀 메모리를 할당한다.

## 헷갈리는 점

ExAllocatePool2와 달리 추가 매개변수 배열과 개수를 받는다.

## 확인 방법

수집 문헌 009번(「Secure Pool Internals: Dynamic KDP Behind The Hood」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about: ExAllocatePool3

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 2004 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Flags` |  |  |  |
| `NumberOfBytes` |  |  |  |
| `Tag` |  |  |  |
| `ExtendedParameters` |  |  |  |
| `ExtendedParametersCount` |  |  |  |

### 반환값

ExAllocatePool3 returns a pointer to the allocated memory.

### 출처

- Microsoft Learn: [ExAllocatePool3](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool3)

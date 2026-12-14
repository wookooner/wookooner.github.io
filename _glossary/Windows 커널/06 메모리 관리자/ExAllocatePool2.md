---
title: "ExAllocatePool2"
ko: "풀 할당 (신규 API)"
kind: function
aliases: ["POOL_FLAG_UNINITIALIZED"]
summary: "커널 풀 메모리를 할당하는 현재 권장 함수(Windows 10 2004+). 기본으로 0으로 초기화한다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[Kernel pool]]", "[[POOL_TYPE]]", "[[ExFreePoolWithTag]]", "[[Pool tag]]", "[[Uninitialized memory]]", "[[ExAllocatePool3]]", "[[ExAllocatePoolWithTag]]"]
status: draft
---

## 어떻게 쓰이나

- `PVOID ExAllocatePool2(POOL_FLAGS Flags, SIZE_T NumberOfBytes, ULONG Tag);`
- 예: `ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'gaTM');`
- 실패하면 `NULL`을 돌려준다(`POOL_FLAG_RAISE_ON_FAILURE`를 주면 예외).
- 해제는 [[ExFreePoolWithTag]] 또는 `ExFreePool`.

## 헷갈리는 점

- 옛 `ExAllocatePoolWithTag`는 **초기화하지 않는다.** 그 메모리를 다 채우지 않고 사용자에게 돌려주면 [[Uninitialized memory|정보 누출]]. ExAllocatePool2는 이 문제를 줄이려고 기본 0 초기화.
- 크기를 `count * size`로 계산할 때 [[Integer overflow]] 주의.
- NULL 검사를 빠뜨리면 [[Null pointer dereference]].

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about: ExAllocatePool2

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

### 반환값

ExAllocatePool2 returns a pointer to the allocated memory.

### 출처

- Microsoft Learn: [ExAllocatePool2](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2)

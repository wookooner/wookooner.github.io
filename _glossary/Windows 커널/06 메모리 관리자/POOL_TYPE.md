---
title: "POOL_TYPE"
ko: "풀 종류"
kind: type
aliases: ["NonPagedPool", "NonPagedPoolNx", "PagedPool", "POOL_FLAGS", "POOL_FLAG_NON_PAGED", "POOL_FLAG_PAGED"]
summary: "풀 할당 종류를 지정하는 열거형(옛 API용). 페이지 아웃 가능 여부와 실행 가능 여부를 정한다."
defined_in: "WDK 헤더 (wdm.h)"
related: ["[[Kernel pool]]", "[[ExAllocatePool2]]", "[[IRQL]]", "[[NX]]"]
status: draft
---

## 어떻게 쓰이나

- `NonPagedPool` — 항상 물리 메모리에 있음, **실행 가능**(옛 기본값).
- `NonPagedPoolNx` — 비페이지, 실행 금지(Windows 8+). 지금은 비페이지 할당의 기본 선택.
- `PagedPool` — page out 가능. `PASSIVE_LEVEL`/`APC_LEVEL`에서만 접근.
- 새 API [[ExAllocatePool2]]는 `POOL_TYPE` 대신 `POOL_FLAGS`(`POOL_FLAG_NON_PAGED`, `POOL_FLAG_PAGED`)를 쓴다.

## 헷갈리는 점

- `DISPATCH_LEVEL` 이상에서 쓰는 데이터는 반드시 비페이지 풀에. 아니면 [[Page fault]] → BSOD. → [[IRQL]]
- `NonPagedPool`(Nx 아님) 할당은 실행 가능한 커널 메모리라 공격에 유리했다. → [[NX]]

---
title: "MDL"
ko: "메모리 디스크립터 리스트"
kind: struct
aliases: ["_MDL", "Memory Descriptor List"]
summary: "Memory Descriptor List. 가상 버퍼가 어떤 물리 페이지들로 이뤄졌는지 기록한 구조체. 사용자 버퍼를 잠가 커널에서 쓸 때 쓴다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[Transfer type]]", "[[Double fetch]]", "[[Paging]]", "[[IRP.MdlAddress]]", "[[IoAllocateMdl]]", "[[MmProbeAndLockPages]]"]
status: draft
---

## 어떻게 쓰이나

- DIRECT I/O에서 I/O Manager가 사용자 버퍼를 MDL로 만들어 `Irp->MdlAddress`에 넣는다. → [[Transfer type]]
- 드라이버는 `MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute)`로 커널 주소를 얻어 쓴다.
- 직접 만들 때: `IoAllocateMdl` → `MmProbeAndLockPages`(예외 가능 → [[SEH|__try]]) → … → `MmUnlockPages` → `IoFreeMdl`.

## 헷갈리는 점

- 커널 매핑과 사용자 매핑이 **같은 물리 페이지**를 본다. 사용자가 다른 스레드에서 내용을 바꿀 수 있다 → [[Double fetch]] 주의.
- `MmGetSystemAddressForMdl`(Safe 없는 옛 매크로)은 실패 시 BSOD.

## 확인 방법

- `dt nt!_MDL <주소>`

## 공식 레퍼런스 (Microsoft Learn)

> An MDL structure is a partially opaque structure that represents a memory descriptor list (MDL).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[MDL.Next|Next]] — 다음 MDL
- [[MDL.Size|Size]] — 크기
- [[MDL.MdlFlags|MdlFlags]] — MDL 플래그
- [[MDL.Process|Process]] — 프로세스
- [[MDL.MappedSystemVa|MappedSystemVa]] — 매핑된 시스템 VA
- [[MDL.StartVa|StartVa]] — 시작 VA
- [[MDL.ByteCount|ByteCount]] — 바이트 수
- [[MDL.ByteOffset|ByteOffset]] — 바이트 오프셋

### 출처

- Microsoft Learn: [MDL](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_mdl)

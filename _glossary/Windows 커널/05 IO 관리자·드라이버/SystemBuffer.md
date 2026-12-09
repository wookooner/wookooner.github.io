---
title: "SystemBuffer"
ko: "시스템 버퍼"
kind: field
aliases: ["AssociatedIrp.SystemBuffer"]
summary: "METHOD_BUFFERED 등에서 I/O Manager가 만든 커널 버퍼. 사용자 입력이 복사되어 오고, 출력도 여기에 쓴다."
defined_in: "IRP의 필드 (AssociatedIrp union)"
related: ["[[Transfer type]]", "[[IRP]]", "[[IO_STATUS_BLOCK]]", "[[Info leak]]"]
status: draft
---

## 어떻게 쓰이나

- `Irp->AssociatedIrp.SystemBuffer`.
- 크기 = `max(InputBufferLength, OutputBufferLength)`. 비페이지 [[Kernel pool|풀]]에 할당.
- 완료 시 I/O Manager가 `Irp->IoStatus.Information` 바이트만큼 사용자 출력 버퍼로 복사한다.

## 헷갈리는 점

- 커널 메모리라 사용자가 도중에 바꿀 수 없다(METHOD_NEITHER와 다름). 그래도 **길이 검사는 드라이버 몫**이다.
- `Information`을 실제로 쓴 크기보다 크게 돌려주면 풀의 이전 내용이 사용자에게 간다 → [[Info leak]].
- 입력 길이가 0이면 `SystemBuffer`가 `NULL`일 수 있다 → [[Null pointer dereference]].

---
title: "IRP.UserBuffer"
ko: "IRP 사용자 출력 버퍼 주소"
kind: "field"
aliases: ["Irp->UserBuffer", "UserBuffer"]
summary: "IRP 내부의 포인터 필드. 사용자 앱의 METHOD_NEITHER 요청에서는 호출자가 제공한 출력 버퍼 주소를 담는다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]", "[[Type3InputBuffer]]", "[[SystemBuffer]]"]
status: "checked"
autolink: false
---

## 어떻게 쓰이나

METHOD_NEITHER 장치 제어 요청에서는 출력 버퍼 주소를 이 필드에서, 입력 버퍼 주소를 현재 I/O 스택 위치의 Type3InputBuffer에서 찾는다. 같은 IRP에 속한 주소라도 데이터 방향과 보관 위치가 다르다.

## 헷갈리는 점

Type3InputBuffer 입력 필드나 I/O 관리자의 SystemBuffer와 같은 필드가 아니다.

## 확인 방법

[IRP의 필드 선언](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)과 [IOCTL 버퍼 설명](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes)에서 저장 위치와 METHOD_NEITHER의 입출력 방향을 확인했다 (2026-12-15).

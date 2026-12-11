---
title: "IRP.UserBuffer"
ko: "IRP 사용자 출력 버퍼 주소"
kind: "field"
aliases: ["Irp->UserBuffer", "UserBuffer"]
summary: "특정 전달 방식에서 호출자의 출력 버퍼 주소를 나타낸다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]", "[[Type3InputBuffer]]", "[[SystemBuffer]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

METHOD_NEITHER 장치 제어 요청에서는 출력 버퍼 주소를 이 필드에서, 입력 버퍼 주소를 현재 I/O 스택 위치의 Type3InputBuffer에서 찾는다. 같은 IRP에 속한 주소라도 데이터 방향과 보관 위치가 다르다.

## 헷갈리는 점

Type3InputBuffer 입력 필드나 I/O 관리자의 SystemBuffer와 같은 필드가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `UserBuffer` 표기를 확인한다.

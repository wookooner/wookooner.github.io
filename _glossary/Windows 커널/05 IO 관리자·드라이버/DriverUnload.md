---
title: "DriverUnload"
ko: "드라이버 언로드 루틴"
kind: function
decl: driver_impl
aliases: ["Unload routine"]
summary: "드라이버를 내릴 때 불리는 정리 함수. DriverEntry에서 만든 것(장치, 링크, 콜백, 타이머)을 모두 정리한다."
defined_in: "드라이버가 구현 · 함수 형식 DRIVER_UNLOAD (wdm.h)"
related: ["[[DRIVER_UNLOAD]]", "[[DriverEntry]]", "[[DRIVER_OBJECT]]", "[[Kernel callbacks]]"]
status: draft
edges: ["함수 형식 [[DRIVER_UNLOAD]]"]
---

## 어떻게 쓰이나

- `VOID DriverUnload(PDRIVER_OBJECT DriverObject);` — `DriverObject->DriverUnload`에 등록.
- 할 일: `IoDeleteSymbolicLink`, `IoDeleteDevice`, [[Kernel callbacks|콜백]] 해제, 할당 메모리 해제.
- 등록하지 않으면 그 드라이버는 내릴 수 없다(`sc stop` 실패).

## 헷갈리는 점

- 정리를 빠뜨리면 이미 해제된 드라이버 코드로 콜백·타이머가 불려 [[Bug check]] → 사실상 [[Use-after-free]].

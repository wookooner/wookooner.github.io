---
title: "장치 스택"
ko: "Device stack"
kind: concept
aliases: ["Device stack", "Filter driver"]
summary: "한 장치에 여러 드라이버의 장치 객체가 층층이 붙은 구조. IRP가 위에서 아래로 전달된다."
related: ["[[DEVICE_OBJECT]]", "[[IRP]]", "[[Minifilter]]", "[[FDO]]", "[[IoAttachDeviceToDeviceStack]]", "[[PDO]]"]
status: draft
---

## 어떻게 쓰이나

- PnP 장치: 버스 드라이버의 PDO(Physical Device Object) 위에 기능 드라이버의 FDO, 그 위아래에 필터 드라이버의 Filter DO.
- `IoAttachDeviceToDeviceStack`으로 붙고, `IoCallDriver`로 아래로 넘긴다.
- IRP의 [[IO_STACK_LOCATION]]도 이 층 수만큼 있다(`DEVICE_OBJECT.StackSize`).

## 헷갈리는 점

- 필터 드라이버는 아래 드라이버로 가는 요청을 가로채 볼 수 있다. 파일 시스템 쪽 필터는 요즘 [[Minifilter]]로 만든다.

## 확인 방법

- `!devstack <장치주소>`, `!devnode`

---
title: "WinObj"
ko: "객체 네임스페이스 탐색 도구"
kind: tool
aliases: ["WinObj64", "Sysinternals WinObj"]
summary: "커널 객체 네임스페이스(\\Device, \\Driver, \\GLOBAL?? 등)를 탐색기처럼 보여주는 Sysinternals 도구."
defined_in: "Sysinternals (Microsoft)"
related: ["[[Object namespace]]", "[[Symbolic link]]", "[[DEVICE_OBJECT]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버가 만든 장치 이름(`\Device\X`)과 [[Symbolic link|심볼릭 링크]](`\GLOBAL??\X`)를 확인할 때 쓴다.
- 객체의 보안 설정(누가 열 수 있는지)도 속성 창에서 볼 수 있다.
- 관리자 권한으로 실행해야 더 많이 보인다.

## 헷갈리는 점

- WinObj는 보기 도구다. 같은 정보를 WinDbg `!object`로도 볼 수 있다.

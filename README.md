# Linux 시스템 이상징후 감시기

Linux 호스트에서 Python 2.7 또는 Python 3.2 이상의 3.x와 표준 라이브러리로 실행하도록 작성했습니다. 셸 실행기가 시작 시 설치된 인터프리터를 한 번 선택합니다. 기본 60초 주기로 집계 지표를 읽고 시작, 경보, 복구, 수집 장애 이벤트를 표준 출력에 JSON 한 줄씩 기록합니다. 수집 중에는 프로세스 목록 조회, 디스크 파일 순회, 외부 명령 실행이 없습니다. 서비스의 낮은 CPU 우선순위는 감시기 자신에게만 적용됩니다.

| 지표 | 기본 경보 | 기본 복구 | 측정 기준 |
| --- | ---: | ---: | --- |
| CPU | 90% 이상 | 85% 이하 | 두 번의 /proc/stat 측정 사이 전체 CPU 시간에서 idle과 iowait를 제외한 비율 |
| 메모리 | 90% 이상 | 85% 이하 | /proc/meminfo의 MemTotal 중 MemAvailable을 제외한 비율 |
| 디스크 | 85% 이상 | 80% 이하 | 기본 경로 / 의 파일시스템 사용량. 일반 사용자가 쓸 수 없는 예약 블록은 분모에서 제외 |

경보와 복구 모두 기본 3회 연속 조건을 충족해야 합니다. 동일 상태에서는 반복 알림을 보내지 않습니다. CPU의 첫 측정은 기준값으로만 사용합니다. 수집 실패 시 해당 지표의 연속 횟수를 초기화하고 기존 경보 상태를 보존합니다. 재시작하면 모든 상태가 초기화됩니다.

## 실행

일반 사용자로 실행할 수 있습니다. `--path`는 해당 경로가 속한 로컬 파일시스템의 사용률을 측정합니다. 필수 마운트의 소실 여부는 아래 설정 파일의 `mounts`로 지정합니다.

```sh
sh linux-watch.sh
# 예시: / 와 /data 를 30초마다 확인하고 디스크 경보 기준을 80%로 설정
sh linux-watch.sh --interval 30 --path / --path /data --disk 80
```

실행기는 `python3`, `python`, `python2.7`, `python2`, `/usr/libexec/platform-python` 순서로 버전을 확인합니다. 별도 경로의 인터프리터는 `/경로/python linux_watch.py`로 직접 지정할 수 있습니다. Python 버전과 별개로 기본 메모리 규칙에는 커널의 `MemAvailable` 값이 필요하며, 추가 규칙은 아래에 설명한 커널 인터페이스를 사용합니다.

## 추가 감지 규칙

`linux-watch.example.json`을 복사해 서버에 실제로 존재하는 대상과 승인된 운영 기준을 입력합니다. 필요한 항목만 남길 수 있습니다. 설정 파일 없이 실행하면 기존 CPU·메모리·디스크 검사만 실행합니다.

```sh
cp linux-watch.example.json linux-watch.json
# linux-watch.json을 서버에 맞게 편집한 뒤 실행
sh linux-watch.sh --config linux-watch.json --check-config
sh linux-watch.sh --config linux-watch.json
```

| 설정 | 판정 방식 | 경보에 포함되는 정보 |
| --- | --- | --- |
| `mounts` | 매 주기 mountinfo에서 경로가 정확히 일치하는지, 쓰기 가능한지, 선택한 소스가 일치하는지 검사. 소실·교체·읽기 전용·같은 경로의 중복 마운트를 첫 관측에서 통보 | 문제 종류, 기대 소스와 관측 소스 |
| `devices` | 읽기 또는 쓰기 완료 건수가 해당 방향의 최소 건수 이상이고 요청당 평균 시간이 기준 이상이며 호스트 I/O PSI도 기준 이상일 때 경보 | 장치명, 구간별 읽기·쓰기 건수 및 평균 밀리초, I/O PSI |
| `load` | 1분 로드가 온라인 논리 CPU 수 × `per_cpu` 이상이고 CPU 또는 I/O PSI도 기준 이상일 때 경보 | 1분·5분 로드, CPU 수, 기준을 넘은 대기 자원과 각 PSI |
| `services` | 지정 cgroup v2에서 CPU 제한 횟수 또는 메모리 high 이벤트가 증가하고 해당 자원의 cgroup PSI가 높으면 경보. OOM kill 증가분은 발견 즉시 별도 사건으로 기록 | 서비스 cgroup 경로, 카운터 증가량, 압박 지표 |
| `sysctl` | 지정 키의 실제 런타임 값을 설정에 적은 기대값과 비교. 첫 불일치, 이탈 중 값 변경, 정상 복귀를 각각 통보 | 키, 기대값, 실제값. 공백 구분 값도 비교 가능 |
| `conntrack_pct` | 현재 연결 추적 엔트리 수가 최대치의 지정 비율 이상일 때 경보 | 현재 수, 최대치, 점유율, 직전 유효 측정 대비 증감 |

PSI는 `some avg60`, 즉 최근 60초 동안 하나 이상의 작업이 해당 자원을 기다린 시간 비율(%)을 사용합니다. I/O PSI는 호스트 전체 값이므로 장치 지연과 동시에 관측된 정황으로 해석합니다. 장치명은 `/sys/class/block`의 이름, 마운트 소스는 `/proc/self/mountinfo`의 표기, 서비스 경로는 `/sys/fs/cgroup` 기준 절대 경로를 사용합니다. 마운트 검사는 상시 쓰기 가능해야 하는 대상에 적용합니다.

예시의 지연 30ms, PSI 5%, 최소 10건은 초기 설정 예시입니다. 대상 장치와 서비스의 정상 구간을 측정해 조정합니다. 로드·장치·서비스 압박·conntrack은 조건 성립 또는 해제가 `--samples`회 연속 관측될 때 상태를 바꿉니다. 장치 I/O가 너무 적고 압박이 계속되면 지연 판정을 유보합니다. 카운터의 첫 관측·감소·장치 또는 cgroup 재생성 시에는 이전 값과의 차이를 경보로 처리하지 않습니다.

설정 검사는 형식과 값의 범위를 확인합니다. 실행할 때 필요한 PSI·cgroup v2 컨트롤러·conntrack 파일이 없거나 접근할 수 없으면 해당 규칙만 `collection_error`를 기록합니다. 첫 관측 전에 발생한 OOM은 과거 누적값으로 취급합니다.

## systemd 및 관제 연동

아래 예시는 /bin/sh 및 nobody 계정이 있는 systemd 환경 기준입니다. 서비스는 호스트의 마운트 상태를 관찰할 수 있도록 일반 사용자 권한으로 실행합니다. 별도 마운트 네임스페이스를 적용하면 감시 대상과 다른 마운트 상태가 보일 수 있습니다. 배포할 때 프로젝트 디렉터리에서 실행합니다.

```sh
sudo install -D -m 0644 linux_watch.py /opt/linux-watch/linux_watch.py
sudo install -m 0755 linux-watch.sh /opt/linux-watch/linux-watch.sh
sudo install -m 0644 linux_checks.py /opt/linux-watch/linux_checks.py
sudo install -m 0644 linux-watch.service /etc/systemd/system/linux-watch.service
sudo systemctl daemon-reload
sudo systemctl enable --now linux-watch.service
journalctl -u linux-watch.service -f -o cat
```

추가 규칙을 서비스에 적용하려면 편집한 설정 파일을 설치합니다.

```sh
sudo install -D -m 0644 linux-watch.json /etc/linux-watch/config.json
sudo systemctl edit linux-watch.service
```

편집기에서 아래 두 줄의 ExecStart 지시문을 포함한 설정을 저장합니다.

```ini
[Service]
ExecStart=
ExecStart=/bin/sh /opt/linux-watch/linux-watch.sh --config /etc/linux-watch/config.json
```

`sudo systemctl restart linux-watch.service` 후 시작 이벤트의 `additional_rules`와 수집 오류를 확인합니다. OOM 종료는 `event=incident` 한 건에 해당 관측 구간의 종료 횟수를 담습니다. 관제에서는 발생 사건으로 집계하며 복구 이벤트를 기다리지 않습니다.

기존 관제 로그 수집기에서 journald의 `_SYSTEMD_UNIT=linux-watch.service`를 선택하고 `MESSAGE`를 JSON으로 파싱합니다. `host`와 `metric`을 묶어 `event=alert`에서 경보를 열고 `recovery`에서 해제합니다. `collection_error`와 `collection_restored`는 지표 수집 장애의 발생·해제 쌍입니다. 로그 보관 기간은 호스트의 journald 설정을 따릅니다.

```json
{"time":"2026-12-07T01:00:00+00:00","host":"web-01","program":"linux-watch","event":"alert","metric":"disk:/","value_pct":87.2,"threshold_pct":85}
```

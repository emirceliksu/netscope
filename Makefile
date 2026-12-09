.PHONY: test integration lint demo docker

test:
	python3 -m unittest -v

# gerçek nmap ile localhost taraması (yaklaşık 30 sn)
integration:
	NETSCOPE_INTEGRATION=1 python3 -m unittest tests.test_integration -v

lint:
	uvx ruff check .

# kurgusal verilerle tam rapor sitesi üretir (report/ klasörü)
demo:
	python3 tools/make_samples.py samples && python3 tools/make_traffic.py samples
	python3 -m netscope import samples/scan-*.xml --db scans/demo.db
	python3 -m netscope baseline create samples/scan-1.xml -f scans/baseline.json
	python3 -m netscope site --db scans/demo.db --pcap samples/traffic.pcap --wifi samples/wifi.txt \
	  --corporate-ssid Kurum-WiFi --baseline scans/baseline.json \
	  --kev-file samples/kev-sample.json --epss-file samples/epss-sample.json --plugins examples/plugins \
	  --vantage guest=samples/vantage-guest.xml --vantage users=samples/vantage-users.xml -o report

docker:
	docker build -t netscope .

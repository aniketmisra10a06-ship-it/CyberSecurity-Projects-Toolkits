from lxml import etree

from gvmautomate.results import parse_results, to_report_dict


SAMPLE_REPORT_XML = """
<get_reports_response>
  <report id="rep-1">
    <report>
      <results>
        <result>
          <name>OpenSSH Outdated Version</name>
          <severity>5.0</severity>
          <threat>Medium</threat>
          <host>192.168.1.50</host>
          <port>22/tcp</port>
          <description>The installed OpenSSH version is outdated.</description>
        </result>
        <result>
          <name>SQL Injection</name>
          <severity>9.8</severity>
          <threat>Critical</threat>
          <host>192.168.1.50</host>
          <port>80/tcp</port>
          <description>A SQL injection vulnerability was detected.</description>
        </result>
      </results>
    </report>
  </report>
</get_reports_response>
"""


def test_parse_results_extracts_all_findings():
    root = etree.fromstring(SAMPLE_REPORT_XML)
    findings = parse_results(root)
    assert len(findings) == 2


def test_parse_results_sorted_by_severity_descending():
    root = etree.fromstring(SAMPLE_REPORT_XML)
    findings = parse_results(root)
    assert findings[0].name == "SQL Injection"
    assert findings[0].severity == 9.8
    assert findings[1].name == "OpenSSH Outdated Version"


def test_to_report_dict_summarizes_by_threat():
    root = etree.fromstring(SAMPLE_REPORT_XML)
    findings = parse_results(root)
    report = to_report_dict("192.168.1.50", findings)
    assert report["finding_count"] == 2
    assert report["summary_by_threat"]["Critical"] == 1
    assert report["summary_by_threat"]["Medium"] == 1

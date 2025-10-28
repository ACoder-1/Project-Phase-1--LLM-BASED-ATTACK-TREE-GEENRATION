import pytest
from unittest.mock import patch, MagicMock
import requests # Added for HTTPError
import json # Added for JSONDecodeError
from src.cve_manager import CVEManager

# Mock environment variable for NVD_API_KEY
@pytest.fixture(autouse=True)
def mock_env_vars():
    with patch.dict( 'os.environ', {'NVD_API_KEY': 'test_api_key'}):
        yield

@pytest.fixture
def cve_manager():
    return CVEManager()

# Mock NVD API response for a single page
def mock_nvd_response_single_page(status_code=200, json_data=None):
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = json_data if json_data else {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-1234",
                    "descriptions": [{"lang": "en", "value": "Test CVE description."}]
                }
            }
        ]
    }
    return mock_resp

# Mock NVD API response for pagination
def mock_nvd_response_pagination(total_results, page_size, current_page):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.raise_for_status.return_value = None

    vulnerabilities = []
    start_idx = current_page * page_size
    end_idx = min(start_idx + page_size, total_results)

    for i in range(start_idx, end_idx):
        vulnerabilities.append({
            "cve": {
                "id": f"CVE-2023-{i+1:04d}",
                "descriptions": [{"lang": "en", "value": f"Description for CVE-{i+1:04d}."}],
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}
                    }]
                }
            }
        })
    
    mock_resp.json.return_value = {
        "totalResults": total_results,
        "vulnerabilities": vulnerabilities
    }
    return mock_resp


class TestCVEManager:

    @patch('requests.Session.get')
    def test_find_relevant_cves_capec_id(self, mock_get, cve_manager):
        # Mock responses for CAPEC and keyword searches
        mock_get.side_effect = [
            mock_nvd_response_single_page(
                json_data={
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2023-0001",
                                "descriptions": [{"lang": "en", "value": "CVE for CAPEC-123."}]
                            }
                        }
                    ]
                }
            ),
            mock_nvd_response_single_page( # Second call for keyword search
                json_data={
                    "totalResults": 0, # No results for keyword search in this specific test scenario
                    "vulnerabilities": []
                }
            )
        ]
        cves = cve_manager.find_relevant_cves("Test Attack", "Test Description", "CAPEC-123")
        assert len(cves) == 1
        assert cves[0]["id"] == "CVE-2023-0001"
        
        # Assert that both calls were made
        assert mock_get.call_count == 2
        mock_get.assert_any_call(
            cve_manager.NVD_API_URL,
            params={'capecId': 'CAPEC-123', 'resultsPerPage': 2000, 'startIndex': 0}
        )
        mock_get.assert_any_call(
            cve_manager.NVD_API_URL,
            params={'keywordSearch': 'Test Attack Test Description', 'resultsPerPage': 2000, 'startIndex': 0}
        )

    @patch('requests.Session.get')
    def test_find_relevant_cves_keyword(self, mock_get, cve_manager):
        mock_get.return_value = mock_nvd_response_single_page(
            json_data={
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-0002",
                            "descriptions": [{"lang": "en", "value": "CVE for keyword search."}]
                        }
                    }
                ]
            }
        )
        cves = cve_manager.find_relevant_cves("Keyword Attack", "Keyword Description")
        assert len(cves) == 1
        assert cves[0]["id"] == "CVE-2023-0002"
        mock_get.assert_called_once_with(
            cve_manager.NVD_API_URL,
            params={'keywordSearch': 'Keyword Attack Keyword Description', 'resultsPerPage': 2000, 'startIndex': 0}
        )

    @patch('requests.Session.get')
    def test_find_relevant_cves_both_deduplication(self, mock_get, cve_manager):
        # Mock responses for CAPEC and keyword searches, with one common CVE
        mock_get.side_effect = [
            mock_nvd_response_single_page(
                json_data={
                    "totalResults": 2,
                    "vulnerabilities": [
                        {"cve": {"id": "CVE-2023-0003", "descriptions": [{"lang": "en", "value": "CVE 3"}]}},
                        {"cve": {"id": "CVE-2023-0004", "descriptions": [{"lang": "en", "value": "CVE 4"}]}}
                    ]
                }
            ),
            mock_nvd_response_single_page(
                json_data={
                    "totalResults": 2,
                    "vulnerabilities": [
                        {"cve": {"id": "CVE-2023-0004", "descriptions": [{"lang": "en", "value": "CVE 4"}]}},
                        {"cve": {"id": "CVE-2023-0005", "descriptions": [{"lang": "en", "value": "CVE 5"}]}}
                    ]
                }
            )
        ]
        cves = cve_manager.find_relevant_cves("Combined Attack", "Combined Description", "CAPEC-456")
        assert len(cves) == 3  # Should be 3 unique CVEs (3, 4, 5)
        assert {c["id"] for c in cves} == {"CVE-2023-0003", "CVE-2023-0004", "CVE-2023-0005"}

    @patch('requests.Session.get')
    def test_pagination(self, mock_get, cve_manager):
        total_cves = 2500
        page_size = 2000

        # First call for page 0
        mock_get.side_effect = [
            mock_nvd_response_pagination(total_cves, page_size, 0),
            mock_nvd_response_pagination(total_cves, page_size, 1) # Second call for page 1
        ]

        cves = cve_manager.find_relevant_cves("Pagination Test", "Description")
        assert len(cves) == total_cves
        assert mock_get.call_count == 2 # Should make two API calls
        # Verify calls were made with correct startIndex
        mock_get.assert_any_call(
            cve_manager.NVD_API_URL,
            params={'keywordSearch': 'Pagination Test Description', 'resultsPerPage': 2000, 'startIndex': 0}
        )
        mock_get.assert_any_call(
            cve_manager.NVD_API_URL,
            params={'keywordSearch': 'Pagination Test Description', 'resultsPerPage': 2000, 'startIndex': 2000}
        )

    @patch('requests.Session.get')
    def test_extract_cve_details_cvss_v31(self, mock_get, cve_manager):
        mock_get.return_value = mock_nvd_response_single_page(
            json_data={
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-0006",
                            "descriptions": [{"lang": "en", "value": "CVSS v3.1 test."}
                            ],
                            "metrics": {
                                "cvssMetricV31": [{
                                    "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}
                                }]
                            }
                        }
                    }
                ]
            }
        )
        cves = cve_manager.find_relevant_cves("CVSS Test", "Description")
        assert len(cves) == 1
        assert cves[0]["cvss_score"] == 9.8
        assert cves[0]["severity"] == "CRITICAL"

    @patch('requests.Session.get')
    def test_extract_cve_details_cvss_v30_fallback(self, mock_get, cve_manager):
        mock_get.return_value = mock_nvd_response_single_page(
            json_data={
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-0007",
                            "descriptions": [{"lang": "en", "value": "CVSS v3.0 test."}
                            ],
                            "metrics": {
                                "cvssMetricV30": [{
                                    "cvssData": {"baseScore": 8.0, "baseSeverity": "HIGH"}
                                }]
                            }
                        }
                    }
                ]
            }
        )
        cves = cve_manager.find_relevant_cves("CVSS Test", "Description")
        assert len(cves) == 1
        assert cves[0]["cvss_score"] == 8.0
        assert cves[0]["severity"] == "HIGH"

    @patch('requests.Session.get')
    def test_extract_cve_details_cvss_v2_fallback(self, mock_get, cve_manager):
        mock_get.return_value = mock_nvd_response_single_page(
            json_data={
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-0008",
                            "descriptions": [{"lang": "en", "value": "CVSS v2 test."}
                            ],
                            "metrics": {
                                "cvssMetricV2": [{
                                    "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}
                                }]
                            }
                        }
                    }
                ]
            }
        )
        cves = cve_manager.find_relevant_cves("CVSS Test", "Description")
        assert len(cves) == 1
        assert cves[0]["cvss_score"] == 5.0
        assert cves[0]["severity"] == "MEDIUM"

    @patch('requests.Session.get')
    def test_api_error_handling(self, mock_get, cve_manager):
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_response.text = "Not Found"
        mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError("404 Not Found", response=mock_response)
        mock_get.return_value = mock_response # Ensure get returns a mock response object

        cves = cve_manager.find_relevant_cves("Error Test", "Description")
        assert len(cves) == 0

    @patch('requests.Session.get')
    def test_json_decode_error(self, mock_get, cve_manager):
        mock_get.return_value.json.side_effect = json.JSONDecodeError("Invalid JSON", "doc", 0)
        cves = cve_manager.find_relevant_cves("JSON Error Test", "Description")
        assert len(cves) == 0

    @patch('requests.Session.get')
    def test_no_api_key_rate_limit(self, mock_get):
        # Temporarily remove API key from env for this test
        with patch.dict('os.environ', {'NVD_API_KEY': ''}):
            manager_no_key = CVEManager()
            assert manager_no_key.rate_limit_delay == manager_no_key.RATE_LIMIT_DELAY_NO_KEY

    @patch('requests.Session.get')
    def test_with_api_key_rate_limit(self, mock_get):
        # API key is mocked by fixture
        manager_with_key = CVEManager()
        assert manager_with_key.rate_limit_delay == manager_with_key.RATE_LIMIT_DELAY_WITH_KEY

    @patch('requests.Session.get')
    def test_empty_vulnerabilities_list(self, mock_get, cve_manager):
        mock_get.return_value = mock_nvd_response_single_page(
            json_data={
                "totalResults": 0,
                "vulnerabilities": []
            }
        )
        cves = cve_manager.find_relevant_cves("Empty Test", "Description")
        assert len(cves) == 0

    @patch('requests.Session.get')
    def test_pagination_empty_vulnerabilities_but_total_results_exists(self, mock_get, cve_manager):
        # Simulate a scenario where totalResults is > 0 but vulnerabilities list is empty
        mock_get.side_effect = [
            mock_nvd_response_pagination(total_results=10, page_size=5, current_page=0), # First page has data
            mock_nvd_response_single_page(json_data={
                "totalResults": 10,
                "vulnerabilities": [] # Second page is empty but totalResults still 10
            })
        ]
        cves = cve_manager.find_relevant_cves("Pagination Edge Case", "Description")
        assert len(cves) == 5 # Should only get the first page's data
        assert mock_get.call_count == 2 # Should make two API calls


#include <gtest/gtest.h>
#include "config_parser.hpp"
#include "configuration/config_parser.hpp"
#include "json_and_schemas_examples.hpp"
#include "configuration/schema.inc"

#include <stdexcept>
#include <semver/semver.hpp>

class ConfigParserTest : public ::testing::Test 
{
public:
    static nlohmann::json createJsonObject(const std::string& json_str)
    {
        auto config_parser = createParser();
        return config_parser.createJsonObject(json_str);
    }

    static void validateJsonAgainstSchema(const nlohmann::json& json, const nlohmann::json& schema)
    {
        auto config_parser = createParser();
        config_parser.validateJsonAgainstSchema(json, schema);
    }

private:
    static owlsm::config::ConfigParser createParser()
    {
        return owlsm::config::ConfigParser(std::string(SHORT_VALID_JSON_3), std::string(SHORT_VALID_SCHEMA_3));
    }
};

TEST_F(ConfigParserTest, createJsonObject_invalid_json) 
{
    EXPECT_ANY_THROW(ConfigParserTest::createJsonObject(std::string(INVALID_SHORT_JSON_1)));
}

TEST_F(ConfigParserTest, createJsonObject_empty_json) 
{
    EXPECT_ANY_THROW(ConfigParserTest::createJsonObject(std::string(EMPTY_JSON_2)));
}

TEST_F(ConfigParserTest, createJsonObject_valid_json) 
{
    EXPECT_NO_THROW(ConfigParserTest::createJsonObject(std::string(SHORT_VALID_JSON_3)));
}

TEST_F(ConfigParserTest, validateJsonAgainstSchema_valid) 
{
    auto json = ConfigParserTest::createJsonObject(std::string(SHORT_VALID_JSON_3));
    auto schema = ConfigParserTest::createJsonObject(std::string(SHORT_VALID_SCHEMA_3));
    EXPECT_NO_THROW(ConfigParserTest::validateJsonAgainstSchema(json, schema));
}

TEST_F(ConfigParserTest, validateJsonAgainstSchema_invalid) 
{
    auto json = ConfigParserTest::createJsonObject(std::string(SHORT_VALID_JSON_3));
    auto schema = ConfigParserTest::createJsonObject(std::string(SHORT_INVALID_SCHEMA_3));
    EXPECT_ANY_THROW(ConfigParserTest::validateJsonAgainstSchema(json, schema));
}

TEST_F(ConfigParserTest, default_values_are_set) 
{
    const std::string json_str(CONFIG_JSON_ONLY_FEATURES_4);
    const std::string schema_str(REAL_SCHEMA_4);
    owlsm::config::ConfigParser parser(json_str, schema_str);
    auto config = parser.getConfig();
    EXPECT_TRUE(config.features.file_monitoring.enabled);
    EXPECT_TRUE(config.features.file_monitoring.events.unlink);
    EXPECT_TRUE(config.features.file_monitoring.events.chmod);
    EXPECT_TRUE(config.features.file_monitoring.events.chown);
    EXPECT_TRUE(config.features.file_monitoring.events.file_create);
    EXPECT_TRUE(config.features.file_monitoring.events.rename);
    EXPECT_TRUE(config.features.file_monitoring.events.write);
    EXPECT_TRUE(config.features.file_monitoring.events.read);
    EXPECT_TRUE(config.features.file_monitoring.events.mkdir);
    EXPECT_TRUE(config.features.file_monitoring.events.rmdir);
    EXPECT_TRUE(config.features.network_monitoring.enabled);
    EXPECT_TRUE(config.features.shell_commands_monitoring.enabled);
    EXPECT_EQ(config.userspace.max_events_queue_size, 10000);
    EXPECT_EQ(config.userspace.output_type, owlsm::config::OutputType::JSON);
    EXPECT_EQ(config.userspace.log_level, LOG_LEVEL_INFO);
    EXPECT_EQ(config.kernel.log_level, LOG_LEVEL_ERROR);
    EXPECT_TRUE(config.rules_config.rules.empty());
}

TEST_F(ConfigParserTest, real_config_is_parsed_correctly) 
{
    const std::string json_str(REAL_JSON_5);
    const std::string schema_str(REAL_SCHEMA_4);
    owlsm::config::ConfigParser parser(json_str, schema_str);
    auto config = parser.getConfig();
    
    // Check features
    EXPECT_TRUE(config.features.file_monitoring.enabled);
    EXPECT_FALSE(config.features.file_monitoring.events.unlink);
    EXPECT_TRUE(config.features.file_monitoring.events.chmod);
    EXPECT_TRUE(config.features.file_monitoring.events.read);
    EXPECT_TRUE(config.features.network_monitoring.enabled);
    EXPECT_TRUE(config.features.shell_commands_monitoring.enabled);

    // Check userspace and kernel config
    EXPECT_EQ(config.userspace.max_events_queue_size, 55);
    EXPECT_EQ(config.userspace.output_type, owlsm::config::OutputType::JSON);
    EXPECT_EQ(config.userspace.log_level, LOG_LEVEL_WARNING);
    EXPECT_EQ(config.kernel.log_level, LOG_LEVEL_DEBUG);

    // Check id_to_string
    EXPECT_EQ(config.rules_config.id_to_string.size(), 2);
    EXPECT_EQ(config.rules_config.id_to_string[0].value, ".ssh/id_rsa");
    EXPECT_EQ(config.rules_config.id_to_string[0].string_type, STRING_TYPE_CONTAINS);
    EXPECT_EQ(config.rules_config.id_to_string[1].value, "curl");
    EXPECT_EQ(config.rules_config.id_to_string[1].string_type, STRING_TYPE_DEFAULT);

    // Check id_to_predicate
    EXPECT_EQ(config.rules_config.id_to_predicate.size(), 3);
    EXPECT_EQ(config.rules_config.id_to_predicate[0].field, TARGET_FILE_PATH);
    EXPECT_EQ(config.rules_config.id_to_predicate[0].comparison_type, COMPARISON_TYPE_CONTAINS);
    EXPECT_EQ(config.rules_config.id_to_predicate[0].string_idx, 0);
    EXPECT_EQ(config.rules_config.id_to_predicate[0].numerical_value, -1);
    EXPECT_EQ(config.rules_config.id_to_predicate[0].fieldref, FIELD_TYPE_NONE);
    
    EXPECT_EQ(config.rules_config.id_to_predicate[1].field, PROCESS_FILE_FILENAME);
    EXPECT_EQ(config.rules_config.id_to_predicate[1].comparison_type, COMPARISON_TYPE_ENDS_WITH);
    EXPECT_EQ(config.rules_config.id_to_predicate[1].string_idx, 1);
    EXPECT_EQ(config.rules_config.id_to_predicate[1].numerical_value, -1);
    EXPECT_EQ(config.rules_config.id_to_predicate[1].fieldref, FIELD_TYPE_NONE);
    
    EXPECT_EQ(config.rules_config.id_to_predicate[2].field, PROCESS_PID);
    EXPECT_EQ(config.rules_config.id_to_predicate[2].comparison_type, COMPARISON_TYPE_EQUAL);
    EXPECT_EQ(config.rules_config.id_to_predicate[2].string_idx, -1);
    EXPECT_EQ(config.rules_config.id_to_predicate[2].numerical_value, 1000);
    EXPECT_EQ(config.rules_config.id_to_predicate[2].fieldref, FIELD_TYPE_NONE);

    // Check id_to_ip (empty in REAL_JSON_5)
    EXPECT_EQ(config.rules_config.id_to_ip.size(), 0);

    // Check rules
    EXPECT_EQ(config.rules_config.rules.size(), 1);
    EXPECT_EQ(config.rules_config.rules[0].id, 100);
    EXPECT_EQ(config.rules_config.rules[0].action, BLOCK_EVENT);
    EXPECT_EQ(config.rules_config.rules[0].metadata.description, "Test rule");
    
    // Check applied_events
    EXPECT_EQ(config.rules_config.rules[0].applied_events.size(), 2);
    EXPECT_EQ(config.rules_config.rules[0].applied_events[0], READ);
    EXPECT_EQ(config.rules_config.rules[0].applied_events[1], WRITE);
    
    // Check tokens
    EXPECT_EQ(config.rules_config.rules[0].tokens.size(), 6);
    EXPECT_EQ(config.rules_config.rules[0].tokens[0].operator_type, OPERATOR_PREDICATE);
    EXPECT_EQ(config.rules_config.rules[0].tokens[0].predicate_idx, 0);
    EXPECT_EQ(config.rules_config.rules[0].tokens[1].operator_type, OPERATOR_PREDICATE);
    EXPECT_EQ(config.rules_config.rules[0].tokens[1].predicate_idx, 1);
    EXPECT_EQ(config.rules_config.rules[0].tokens[2].operator_type, OPERATOR_AND);
    EXPECT_EQ(config.rules_config.rules[0].tokens[3].operator_type, OPERATOR_PREDICATE);
    EXPECT_EQ(config.rules_config.rules[0].tokens[3].predicate_idx, 2);
    EXPECT_EQ(config.rules_config.rules[0].tokens[4].operator_type, OPERATOR_NOT);
    EXPECT_EQ(config.rules_config.rules[0].tokens[5].operator_type, OPERATOR_AND);
}

TEST_F(ConfigParserTest, string_value_too_long_fails_validation) 
{
    const std::string json_str(INVALID_STRING_TOO_LONG_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, string_type_not_integer_fails_validation) 
{
    const std::string json_str(INVALID_STRING_TYPE_NOT_INTEGER_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, invalid_field_name_fails_validation) 
{
    const std::string json_str(INVALID_FIELD_NAME_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, both_indices_set_fails_validation) 
{
    const std::string json_str(INVALID_BOTH_INDICES_SET_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, rule_with_zero_tokens_fails_validation) 
{
    const std::string json_str(RULE_WITH_ZERO_TOKENS_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, empty_id_to_predicate_fails_validation) 
{
    const std::string json_str(INVALID_EMPTY_ID_TO_PREDICATE_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_ANY_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, empty_id_to_string_passes_validation)
{
    const std::string json_str(VALID_EMPTY_ID_TO_STRING_JSON);
    const std::string schema_str(REAL_SCHEMA_4);
    EXPECT_NO_THROW(owlsm::config::ConfigParser parser(json_str, schema_str));
}

TEST_F(ConfigParserTest, legacy_exec_defaults_to_false_and_is_parsed)
{
    const std::string schema_str(reinterpret_cast<const char*>(g_schema_json), g_schema_json_len);

    owlsm::config::ConfigParser default_parser(std::string(CONFIG_JSON_ONLY_FEATURES_4), schema_str);
    EXPECT_FALSE(default_parser.getConfig().features.legacy_exec);

    owlsm::config::ConfigParser enabled_parser(R"({"features": {"legacy_exec": true}})", schema_str);
    EXPECT_TRUE(enabled_parser.getConfig().features.legacy_exec);
}

TEST_F(ConfigParserTest, kernel_bugs_detection_defaults_to_true_and_is_parsed)
{
    const std::string schema_str(reinterpret_cast<const char*>(g_schema_json), g_schema_json_len);

    owlsm::config::ConfigParser default_parser(std::string(CONFIG_JSON_ONLY_FEATURES_4), schema_str);
    EXPECT_TRUE(default_parser.getConfig().features.kernel_bugs_detection.enabled);

    owlsm::config::ConfigParser empty_object_parser(R"({"features": {"kernel_bugs_detection": {}}})", schema_str);
    EXPECT_TRUE(empty_object_parser.getConfig().features.kernel_bugs_detection.enabled);

    owlsm::config::ConfigParser disabled_parser(R"({"features": {"kernel_bugs_detection": {"enabled": false}}})", schema_str);
    EXPECT_FALSE(disabled_parser.getConfig().features.kernel_bugs_detection.enabled);

    owlsm::config::ConfigParser enabled_parser(R"({"features": {"kernel_bugs_detection": {"enabled": true}}})", schema_str);
    EXPECT_TRUE(enabled_parser.getConfig().features.kernel_bugs_detection.enabled);
}

TEST_F(ConfigParserTest, kernel_bugs_detection_rejects_invalid_keys_and_types)
{
    const std::string schema_str(reinterpret_cast<const char*>(g_schema_json), g_schema_json_len);

    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"features": {"kernel_bugs_detection": {"enabled": "false"}}})", schema_str));
    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"features": {"kernel_bugs_detection": {"enabled": 0}}})", schema_str));
    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"features": {"kernel_bugs_detection": {"unknown_key": true}}})", schema_str));
    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"features": {"kernel_bugs_detection": true}})", schema_str));
}

TEST_F(ConfigParserTest, kubernetes_fields_are_parsed_and_default_disabled)
{
    const std::string schema_str(reinterpret_cast<const char*>(g_schema_json), g_schema_json_len);

    owlsm::config::ConfigParser default_parser(std::string(CONFIG_JSON_ONLY_FEATURES_4), schema_str);
    EXPECT_FALSE(default_parser.getConfig().kubernetes.enabled);
    EXPECT_TRUE(default_parser.getConfig().kubernetes.root_proc_path.empty());
    EXPECT_FALSE(default_parser.getConfig().kubernetes.ignore_host_events);
    EXPECT_TRUE(default_parser.getConfig().kubernetes.ignore_kube_system_events);

    owlsm::config::ConfigParser enabled_only_parser(R"({"kubernetes": {"enabled": true, "root_proc_path": "/host/proc"}})",
                                                    schema_str);
    const auto& enabled_only = enabled_only_parser.getConfig().kubernetes;
    EXPECT_TRUE(enabled_only.enabled);
    EXPECT_EQ(enabled_only.root_proc_path, "/host/proc");
    EXPECT_FALSE(enabled_only.ignore_host_events);
    EXPECT_TRUE(enabled_only.ignore_kube_system_events);

    owlsm::config::ConfigParser k8s_parser(
        R"({"kubernetes": {"enabled": true, "root_proc_path": "/host/proc", "ignore_host_events": true, "ignore_kube_system_events": false}})",
        schema_str);
    const auto& kubernetes = k8s_parser.getConfig().kubernetes;
    EXPECT_TRUE(kubernetes.enabled);
    EXPECT_EQ(kubernetes.root_proc_path, "/host/proc");
    EXPECT_TRUE(kubernetes.ignore_host_events);
    EXPECT_FALSE(kubernetes.ignore_kube_system_events);
}

TEST_F(ConfigParserTest, kubernetes_ignore_flags_reject_non_boolean)
{
    const std::string schema_str(reinterpret_cast<const char*>(g_schema_json), g_schema_json_len);

    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"kubernetes": {"ignore_host_events": "true"}})", schema_str));
    EXPECT_ANY_THROW(owlsm::config::ConfigParser(R"({"kubernetes": {"ignore_kube_system_events": 1}})", schema_str));
}
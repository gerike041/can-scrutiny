import numpy as np
import pytest

from can_scrutiny.ml.hybrid_predictor import (
    HYBRID_FEATURE_COLUMNS,
    HybridPredictor,
)


def make_features() -> dict[str, float]:
    return {
        "arbitration_id": 0x244,
        "is_extended_id": 0,
        "dlc": 8,
        "inter_arrival_time": 0.001,
        "id_inter_arrival_time": 0.006,
        "same_payload_as_previous_id": 0,
        "changed_byte_count": 8,
        "payload_repeat_count_last_20": 2,
        "payload_unique_ratio_last_20": 0.75,
        "id_seen_before": 1,
        "id_count_last_100": 12,
    }


class FakeStage1Model:
    classes_ = np.array([0, 1])

    def __init__(
        self,
        attack_probability: float,
    ) -> None:
        self.attack_probability = attack_probability

        self.received_X = None

    def predict_proba(
        self,
        X,
    ):
        self.received_X = X.copy()

        return np.array(
            [
                [
                    1.0 - self.attack_probability,
                    self.attack_probability,
                ]
            ],
            dtype=np.float64,
        )


class FakeStage2Model:
    def __init__(
        self,
        prediction: int,
    ) -> None:
        self.prediction = prediction

        self.called = False
        self.received_X = None

    def predict(
        self,
        X,
    ):
        self.called = True
        self.received_X = X.copy()

        return np.array(
            [self.prediction],
            dtype=np.uint8,
        )


def test_feature_columns_match_selected_hybrid_model():
    assert HYBRID_FEATURE_COLUMNS == (
        "arbitration_id",
        "is_extended_id",
        "dlc",
        "inter_arrival_time",
        "id_inter_arrival_time",
        "same_payload_as_previous_id",
        "changed_byte_count",
        "payload_repeat_count_last_20",
        "payload_unique_ratio_last_20",
        "id_seen_before",
        "id_count_last_100",
    )


def test_normal_prediction_does_not_call_stage2():
    stage1 = FakeStage1Model(attack_probability=0.49)

    stage2 = FakeStage2Model(prediction=3)

    predictor = HybridPredictor(
        stage1_model=stage1,
        stage2_model=stage2,
        attack_threshold=0.50,
    )

    result = predictor.predict(make_features())

    assert result.label_id == 0
    assert result.label == "normal"

    assert result.attack_probability == pytest.approx(0.49)

    assert result.is_attack is False

    assert stage2.called is False


def test_attack_prediction_is_classified_by_stage2():
    stage1 = FakeStage1Model(attack_probability=0.90)

    stage2 = FakeStage2Model(prediction=3)

    predictor = HybridPredictor(
        stage1_model=stage1,
        stage2_model=stage2,
        attack_threshold=0.50,
    )

    result = predictor.predict(make_features())

    assert result.label_id == 3
    assert result.label == "spoofing"
    assert result.is_attack is True

    assert result.attack_probability == pytest.approx(0.90)

    assert stage2.called is True


def test_threshold_is_inclusive():
    stage1 = FakeStage1Model(attack_probability=0.50)

    stage2 = FakeStage2Model(prediction=1)

    predictor = HybridPredictor(
        stage1_model=stage1,
        stage2_model=stage2,
        attack_threshold=0.50,
    )

    result = predictor.predict(make_features())

    assert result.label == "fuzzing"
    assert result.is_attack is True


def test_features_are_passed_in_fixed_order():
    stage1 = FakeStage1Model(attack_probability=0.20)

    stage2 = FakeStage2Model(prediction=1)

    predictor = HybridPredictor(
        stage1_model=stage1,
        stage2_model=stage2,
    )

    features = make_features()

    predictor.predict(features)

    expected = np.array(
        [[features[feature_name] for feature_name in HYBRID_FEATURE_COLUMNS]],
        dtype=np.float32,
    )

    np.testing.assert_array_equal(
        stage1.received_X,
        expected,
    )


def test_stage2_receives_same_feature_vector():
    stage1 = FakeStage1Model(attack_probability=0.80)

    stage2 = FakeStage2Model(prediction=2)

    predictor = HybridPredictor(
        stage1_model=stage1,
        stage2_model=stage2,
    )

    predictor.predict(make_features())

    np.testing.assert_array_equal(
        stage1.received_X,
        stage2.received_X,
    )


def test_missing_feature_is_rejected():
    predictor = HybridPredictor(
        stage1_model=FakeStage1Model(attack_probability=0.20),
        stage2_model=FakeStage2Model(prediction=1),
    )

    features = make_features()

    del features["id_count_last_100"]

    with pytest.raises(ValueError) as error:
        predictor.predict(features)

    assert "id_count_last_100" in str(error.value)


@pytest.mark.parametrize(
    "threshold",
    [
        -0.01,
        1.01,
    ],
)
def test_invalid_threshold_is_rejected(
    threshold,
):
    with pytest.raises(ValueError):
        HybridPredictor(
            stage1_model=FakeStage1Model(attack_probability=0.20),
            stage2_model=FakeStage2Model(prediction=1),
            attack_threshold=threshold,
        )


def test_invalid_stage2_prediction_is_rejected():
    predictor = HybridPredictor(
        stage1_model=FakeStage1Model(attack_probability=0.90),
        stage2_model=FakeStage2Model(prediction=0),
    )

    with pytest.raises(RuntimeError) as error:
        predictor.predict(make_features())

    assert "Stage 2" in str(error.value)


def test_batch_prediction_matches_single_prediction():
    class FakeStage1Model:
        classes_ = np.asarray(
            [
                0,
                1,
            ]
        )

        def predict_proba(
            self,
            features,
        ):
            attack_probability = features[
                :,
                0,
            ]

            return np.column_stack(
                (
                    1.0 - attack_probability,
                    attack_probability,
                )
            )

    class FakeStage2Model:
        def predict(
            self,
            features,
        ):
            result = []

            for row in features:
                value = row[1]

                if value < 1.0:
                    result.append(1)

                elif value < 2.0:
                    result.append(2)

                else:
                    result.append(3)

            return np.asarray(
                result,
                dtype=np.uint8,
            )

    predictor = HybridPredictor(
        stage1_model=(FakeStage1Model()),
        stage2_model=(FakeStage2Model()),
        attack_threshold=0.50,
    )

    matrix = np.zeros(
        (
            6,
            len(HYBRID_FEATURE_COLUMNS),
        ),
        dtype=np.float64,
    )

    # Stage 1 attack probabilities.
    matrix[
        :,
        0,
    ] = [
        0.10,
        0.49,
        0.50,
        0.60,
        0.80,
        0.99,
    ]

    # Stage 2 classes for attack rows.
    matrix[
        :,
        1,
    ] = [
        0.0,
        0.0,
        0.0,
        1.5,
        2.5,
        0.5,
    ]

    batch = predictor.predict_batch(matrix)

    single_predictions = []

    single_probabilities = []

    for row in matrix:
        features = {
            feature_name: float(row[index])
            for index, feature_name in enumerate(HYBRID_FEATURE_COLUMNS)
        }

        prediction = predictor.predict(features)

        single_predictions.append(prediction.label_id)

        single_probabilities.append(prediction.attack_probability)

    assert np.array_equal(
        batch.label_ids,
        np.asarray(
            single_predictions,
            dtype=np.uint8,
        ),
    )

    assert np.allclose(
        batch.attack_probabilities,
        np.asarray(
            single_probabilities,
            dtype=np.float64,
        ),
    )


def test_batch_prediction_rejects_invalid_feature_count():
    class FakeStage1Model:
        classes_ = np.asarray(
            [
                0,
                1,
            ]
        )

        def predict_proba(
            self,
            features,
        ):
            return np.zeros(
                (
                    len(features),
                    2,
                )
            )

    class FakeStage2Model:
        def predict(
            self,
            features,
        ):
            return np.ones(
                len(features),
                dtype=np.uint8,
            )

    predictor = HybridPredictor(
        stage1_model=(FakeStage1Model()),
        stage2_model=(FakeStage2Model()),
    )

    invalid = np.zeros(
        (
            5,
            len(HYBRID_FEATURE_COLUMNS) - 1,
        )
    )

    with pytest.raises(ValueError):
        predictor.predict_batch(invalid)

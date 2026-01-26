import unittest

from utils import _snapshot_state


class TestSnapshotState(unittest.TestCase):
	def test_snapshot_is_deep_copy(self):
		state = {
			"roots": {
				"rootA": {
					"files": {
						"a.txt": {"size": 1},
					},
					"initialized": True,
				}
			}
		}
		snapshot = _snapshot_state(state)

		self.assertIsNot(snapshot, state)
		self.assertIsNot(snapshot["roots"], state["roots"])
		self.assertIsNot(snapshot["roots"]["rootA"], state["roots"]["rootA"])
		self.assertIsNot(
			snapshot["roots"]["rootA"]["files"],
			state["roots"]["rootA"]["files"],
		)

		state["roots"]["rootA"]["files"]["a.txt"]["size"] = 99
		self.assertEqual(snapshot["roots"]["rootA"]["files"]["a.txt"]["size"], 1)


if __name__ == "__main__":
	unittest.main()
